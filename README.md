# @wavvon/sdk

[![npm](https://img.shields.io/npm/v/@wavvon/sdk)](https://www.npmjs.com/package/@wavvon/sdk)
[![CI](https://github.com/Wavvon/Wavvon-sdk-js/actions/workflows/ci.yml/badge.svg)](https://github.com/Wavvon/Wavvon-sdk-js/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D20-339933?logo=node.js&logoColor=white)](package.json)

Write programs that talk to a [Wavvon](https://github.com/Wavvon) hub: bots,
apps with slash commands and buttons, event consumers, mini-app hosts, and
receivers for outgoing webhooks.

A program on Wavvon is a client like any other: an Ed25519 keypair, the same
challenge-response login, the same permissions. There is no bot account. What
makes a program an *app* is a role carrying `apps.register`. The design this
package implements is
[sdk.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk.md) (tier 1, plus identity: devices, pairing, recovery, backup).

- TypeScript, ESM, strict types. Node 20 or later, and browsers.
- Depends on `@noble/curves`, `@noble/hashes`, `@noble/ciphers`, `@scure/bip39` and `openapi-fetch`.
  Voice on Node also needs `werift` (an optional peer dependency, Node 22+); in a browser it uses the native `RTCPeerConnection` and needs nothing.
- Apache-2.0, so a closed-source program can use it.

## Install

```sh
npm install @wavvon/sdk
```

On Node 20, pass a WebSocket implementation (the `ws` package) as
`new WavvonClient({ ..., WebSocket })`. Node 22+ and browsers have one built in.

## Quick start

```js
import { createServer } from "node:http";
import { WavvonClient, createDispatchHandler, toNodeListener } from "@wavvon/sdk";

const client = new WavvonClient({
  hubUrl: "https://hub.example",
  seed: process.env.WAVVON_SEED,          // 32-byte Ed25519 seed, hex. Never sent anywhere.
  inviteCode: process.env.WAVVON_INVITE,  // only needed the first time, on an invite-only hub
});
const { public_key: hubPublicKey } = await client.info();

createServer(toNodeListener(createDispatchHandler({
  hubPublicKey,
  onSlashCommand: (inv) => ({ reply: { body: `you said: ${inv.args_raw}` } }),
}))).listen(8080);

await client.setAppProfile({
  name: "Echo",
  webhook_url: "https://bot.example/hook",
  // What the program needs to run, so an admin sees what is missing. Grants nothing.
  needs: [{ permission: "messages.send" }],
});
await client.setAppCommands([{ name: "echo", description: "Repeat after me" }]);

const events = client.connect();
events.on("message", ({ message }) => console.log(message.sender, message.content));
events.on("unknown", (e) => console.log("new frame type:", e.rawType));
```

A fuller one is [examples/echo-bot.mjs](examples/echo-bot.mjs).

## What is in it

| Piece | Entry point |
|---|---|
| Login (challenge, sign, verify) that renews itself | `WavvonClient`, `authenticate`, `identityFromSeed` |
| Every REST route, typed from `openapi.yaml` | `client.rest.GET/POST/PUT/PATCH/DELETE` |
| The same routes with no session, for a hub not joined yet | `publicClient(hubUrl)`, `hubInfo(hubUrl)` |
| Retry with backoff on 429, 5xx, timeouts | built into `client.rest`; `fetchWithRetry` |
| Capability checks | `client.hasCapability`, `client.requireCapability` |
| Keyset paging to the end of a list | `paginate` |
| WebSocket events with resume after reconnect | `client.connect()` -> `EventStream` |
| HTTP polling instead of a socket | `client.pollEvents(cursor)` |
| App registration | `setAppProfile`, `setAppCommands`, `setAppSubscriptions`, `getAppRegistration` |
| Declared permission needs, read back with `held` per entry | `setAppProfile({ needs })`, `getAppRegistration()` |
| Slash command and button webhooks | `createDispatchHandler`, `verifyDispatch` |
| Outgoing webhook receiver | `verifyOutgoingWebhook` |
| Invite-directory listing (find me and invite me) | `publishListing`, `unpublishListing` |
| Client listing, and a `wavvon publish` command | `publishClientListing`, `unpublishClientListing`, `npx @wavvon/sdk publish` |
| Mini-app host | `EventStream.announceApp`, `dismissApp`, `sendMiniAppMessage` |
| Voice: join a room, send and receive end-to-end encrypted Opus | `client.joinVoice(channelId)` -> `Voice` |
| Multi-device E2E DMs: one key per device, verified device lists, notices | `client.devices()` -> `Devices`, `client.dms()` -> `Dms` |

## Building a full client

Besides programs, the SDK carries what a user-facing client needs from the login:

```js
const client = new WavvonClient({
  hubUrl,
  identity: keys,                                          // IdentityKeys: presents its cert and the control chain
  keyStore,                                                // persisted: this install's device DM key, pins and sessions
  hubPublicKey,                                            // follow an endorsed key rotation, refuse a stranger
  session: stored,                                         // adopt a stored token: no login until it dies
  capabilities: storedCaps,                                // /info capabilities already read: no /info until hub_updated
  onSession: (s) => persist(s),                            // every token the client obtains itself
  certifications: (ctx) => gatherFor(ctx.identityId),      // called once per login
  securityNonce, securityLevel,                            // from solveSecurityLevel(pubkey, level)
});
client.session; // { token, scope, canonicalPubkey }
```

`/auth/*` goes to `/info.farm_url` when it shares the hub origin (a paired device always logs in at the hub).
The verify request also takes `challengeToken` and `allianceVoiceGrant`.

## Identity: master, linked devices, recovery

An identity's id is the public half of a one-time genesis key. Which key acts
for it is the **control chain**: signed, hash-linked records the SDK checks on
every read (`ControlChain`, `readControlChain`). One device holds the
controller key and is the **master**; every other device is **linked** and
signs only as itself. The design is
[identity-control.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/identity-control.md).

```ts
const keys = await IdentityKeys.create({ deviceLabel: "laptop" }); // this device is the master
save(keys.toJSON());                                              // the key file: persist it, never send it
const client = new WavvonClient({ hubUrl, identity: keys });
await client.login();                                             // presents the cert and the chain

await publishHomeHubs(keys, ["https://home.example"]);            // nothing is chosen for the user
const host = await createPairingOffer(keys, ["https://home.example"]); // link a device (master only)
```

Nothing is automatic: the SDK never designates a home hub, never publishes a
policy and never transfers on its own. The program calls the action.

| What | Who | Call |
| --- | --- | --- |
| Name the home hubs | master | `publishHomeHubs(keys, hubs)` |
| Link a device | master + new device | `createPairingOffer`, `awaitPairingClaim`, `approvePairing` / `claimPairing`, `awaitPairingComplete` |
| Unlink a device | master | `client.devices().unlink(subkey)` or `revokeDevice(keys, subkey, hubs)` |
| Remove this device | any device | `client.devices().retire()` |
| Idle limit of a linked device | master | `client.devices().setIdleDays(deviceId, days)` |
| Move the master role | linked device, then master | `offerToBecomeMaster`, `controllerCandidates`, `transferControl` |
| Follow the chain | any device | `refreshControl(keys, hubs)` (or `keys.adoptChain`) |
| Guardians | master | `RecoveryPhrase`, `enrolRecoveryTotp`, `startPasskeyRegistration`, `friendGuardian` + `putRecoveryFriends`, `adminFactor`, then `publishRecoveryPolicy` (`recoveryPolicyWarnings` first); it also moves the master to a new controller key, so save the key file on its change |
| Recover a lost identity | new device | `startRecovery` (`recoveryPolicies` lists the policies it can start `from`: the live one, and those replaced in the last 30 days, which need every guardian), `RecoveryAttempt.provePhrase/proveTotp/passkeyPages`, `complete` |
| Stop a recovery | master | `cancelRecovery(keys, requestHash, hubs)` on `identity_recovery_requested` |
| Be a guardian | a friend, a hub admin | `acceptGuardianRole`, `approveAsFriend`; `listAdminRecoveryRequests`, `decideAdminRecovery` |

A program is a one-device master with no recovery:
`IdentityKeys.createProgram()`, then name its home hub explicitly. Peers are
pinned by identity id, chain sequence and head hash: a hub serving an older
chain is refused (`ControlRollbackError`), two transfers from one head block
the conversation (`IdentityConflictError`), a recovery is shown as a notice.

## Listing a program in the directory

A Wavvon directory keeps an invite directory: signed `wavvon.identity`
listings of people and programs that want to be found and invited
([invite-directory.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/invite-directory.md)).
`publishListing` builds the document with `pubkey` from your identity,
signs its exact bytes and posts it; `unpublishListing` sends the signed
delete. The seed never leaves the process.

```js
import { identityFromSeed, publishListing, unpublishListing } from "@wavvon/sdk";

const identity = identityFromSeed(process.env.WAVVON_SEED);
const url = await publishListing(identity, {
  name: "Echo",
  tagline: "Repeats what you say",
  tags: ["utility"],
  languages: ["en"],
  contact: { home_hub: "https://hub.example" },   // or { endpoint: "https://bot.example/invites" }
  app: { commands: [{ name: "echo", description: "Repeat after me" }] },
}, { directory: "https://directory.example" });

await unpublishListing(identity, { directory: "https://directory.example" });
```

`contact` must name exactly one route; the SDK refuses anything else before
sending. `kind` defaults to `"program"` and `listedAt` to now: the
directory keeps only the newest listing per key. A refusal (bad field, wrong
signature, an older `listedAt`) throws `DirectoryError` with the reason the
directory gave; 429 and 5xx are retried like hub calls. See
[examples/publish-listing.mjs](examples/publish-listing.mjs).

An `IdentityKeys` (a controlled identity) is filed under its identity id:
the listing carries the control chain and is signed by the controller key,
so only the master device publishes or removes it; a linked device gets
`NotMasterError` before anything is sent. `listingSigner` says which key
signs and which id the listing is filed under.

## Publishing from the command line

The package carries a `wavvon` command that publishes a listing file without
any code: a `.wavvonclient` (`"format": "wavvon.client"`) for a client, or
a `wavvon.identity` listing for a person or program.

```sh
export WAVVON_SEED=<64 hex chars>     # or --seed-file <path>; never an argument
npx @wavvon/sdk publish my-client.wavvonclient --directory https://directory.example
npx @wavvon/sdk publish --remove my-client.wavvonclient --directory https://directory.example
```

It fills `author_pubkey` (or `pubkey`) from the key, signs the exact
payload bytes, posts them and prints the listing URL; `--remove` sends the
signed delete. `WAVVON_DIRECTORY` can stand in for `--directory`. A
refusal is printed as the directory wrote it. A client listing is identified
by the hash of its bytes, so remove it with the same file you published. A
minimal `.wavvonclient`:

```json
{
  "format": "wavvon.client",
  "version": 1,
  "name": "Tiny Client",
  "tagline": "A minimal Wavvon client",
  "description": "Text only, for the terminal.",
  "maintainer": "Your name",
  "platforms": ["linux"],
  "languages": ["en"],
  "features": { "text": { "support": "full" } }
}
```

## Voice

On Node: `npm install werift`. A browser needs nothing; a bundler never sees `werift`.

```ts
const voice = await client.joinVoice(channelId); // DH publish, join, WebRTC, key offer
voice.sendOpus(packet);                          // one 20 ms Opus packet, paced to real time
voice.setPosition(zoneId, [40, 60]);             // proximity rooms: coalesced, >= 50 ms apart
for await (const ev of voice) {
  if (ev.type === "audio") ev.opus;              // decrypted, with from, senderId, ts, ctr
}
await voice.leave();
```

**Audio stays outside the SDK.** There is no capture, playback, Opus codec or
mixing: the program hands in encoded 20 ms Opus packets (`sendOpus`) and gets
encoded packets out (`audio` events). In a browser that is WebCodecs or a
worker around libopus; on the desktop it is the native pipeline.

Options of `joinVoice(channelId, opts)`:

- `stream`: the program's main `EventStream`. Voice then rides it instead of opening
  a socket of its own, and `leave()` leaves it open.
- `transport`: `"auto"` (default: `RTCPeerConnection` when the global exists,
  werift otherwise), `"browser"`, `"werift"`, or any `VoiceTransport`.

Room operations on `Voice`: `startWhisper(targets)`, `stopWhisper()`,
`setWhisperOptout(on)`, `setSelfState(muted, deafened)`, `raiseHand()`,
`lowerHand(pubkey?)`, `raisedHands()`, `grantTalk(pubkey)`, `listPins()`,
`pin(pubkey)`, `unpin(pubkey)`, `kick(pubkey)`, `requestMove(pubkey, channelId)`,
`createZone`, `destroyZone`, `setPosition`. Their pushes arrive as the events
`hands`, `pins`, `self_state`, `whisper`, `talk_granted`, `move_requested`.

Alliance voice: `client.joinAllianceVoice(allianceId, channelId)` mints a grant on
your hub, logs in at the owning hub as a voice-only visitor on a socket of its
own, and returns a `Voice` for that room. Both hubs need `voice.alliance`.

The SDK owns key distribution and rotation, pacing, the replay watermark and
the position rate limit; mute, deafen, moves and a changed device key are the
program's to decide (`setMuted`, `setDeafened`, `move_requested`,
`key_skipped`). Only 20 ms Opus packets are accepted: there is no PCM
encoder, so bring your own (or pass through an Ogg Opus source). Sender keys
are wrapped to the device key each listener joined with, checked against the
pins in the client's `keyStore` (in memory unless you pass one). The design is
[sdk-voice.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk-voice.md).

## Direct messages

Every device of a user reads and writes every conversation. Each install holds
its own random X25519 device key in the client's `keyStore` (persist it, or the
program is a new device on every start):

```ts
const client = new WavvonClient({ hubUrl, identity, keyStore: myStore });
await client.devices().start(client.connect()); // publish on every home hub, report use daily, follow dm_devices_changed
client.devices().onEvent((e) => {});            // device_added, device_key_changed, identity_changed, identity_conflict, device_detached, ...
await client.devices().setIdleDays(deviceId, 30); // master only, per linked device: 7, 30, 90, 180, 365, or 0 for never; none is signed unless you call it

const dms = client.dms();
const conv = await dms.createConversation(peerPubkey);
await dms.sendText(conv.id, "hi");              // sealed once, one slot per device of both users
for (const m of await dms.messages(conv.id)) console.log(m.content?.content ?? m.error?.kind);
```

A device whose key changed is left out until `acceptDeviceKey`; a peer whose
chain forked into two transfers blocks the conversation until `acceptIdentityHead`.
`send` never falls back to plaintext. Pairing can hand the new device the
history (`approvePairing({ history: await dms.exportHistory() })`, then
`dms.importHistory(paired.history)`). The design is
[multi-device-dms.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/multi-device-dms.md).

## Screen share and camera

Browser (or webview) only: both carry the platform's `MediaStream`. Capture stays
with the program.

```ts
import { CameraMesh, StreamRtc } from "@wavvon/sdk";

const streams = new StreamRtc(events, { onFailed: (streamId, role) => {} });
const screen = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: true });
const share = streams.share(channelId, screen, { maxKbps: 4000, onEnded: () => {} });
await share.ready;                                   // rejects with the hub's reason
share.stop();

events.on("screen_share_started", async (s) => {
  video.srcObject = await streams.view(s.stream_id, s.has_audio);
});

// Before joining the voice room: the hub lists the open cameras once, at join.
const cameras = new CameraMesh(events, channelId, {
  publicKey,                                         // the key the hub seats you under
  onCameras: (keys) => {},                           // whose camera is on: `cameras.watch(key)` opens one
  onStream: (key, stream) => {},
  onGone: (key) => {},
  onRefused: (message) => {},                        // the camera is already off again
});
cameras.enable(await navigator.mediaDevices.getUserMedia({ video: true }));
```

`events` is the client's `EventStream`. A program that owns its socket passes a
`send` function instead and feeds the hub's messages to `handle`. Screen shares go
through the hub; cameras are peer to peer, so opening one shows each side the
other's address and happens only when a program calls `watch`. They need
`voice.camera.request`, and find each other through Google's
public STUN server unless you pass `iceServers`. A new socket holds none of the
old one's shares and views: start them again after a reconnect. A camera, and
those you watch, come back by themselves once the room is joined again.

## Capabilities each feature needs

Hubs say what they support in `GET /info` `capabilities`. The SDK checks those
strings and never compares version numbers. A feature the hub does not
advertise throws `UnsupportedByHubError`. The client reads `/info` once (at
login, or the first check) or takes the `capabilities` option, and reads it
again after a `hub_updated` frame on its stream or `client.info(true)`.

| Feature | Capability |
|---|---|
| `setAppProfile`, `setAppCommands`, `setAppSubscriptions`, `getAppRegistration`, embeds, game cards | `apps.register` |
| `needs` in `setAppProfile` (left out, not refused, on a hub without it) | `apps.needs` |
| `verifyDispatch` / `verifyOutgoingWebhook` (they require `X-Wavvon-Signature-V1`) | `webhooks.signedtimestamp` |
| Paging `GET /users`, `/conversations/{id}/messages`, `/admin/reports` | `list.cursor` |
| Paging bans, mutes, invites, pending, conversations, pins, polls | `list.cursor.lists` |
| `ping` / `pong` over the socket | `ws.ping` |
| `joinVoice` | `channels.voice` and `voice.webrtc` |
| `StreamRtc` (not checked by the SDK: ask `client.hasCapability` first) | `streams.webrtc` |

Login, REST, the socket and polling need no capability.

## Behaviour you can rely on

- **A transient failure is never an answer.** 429, 5xx, timeouts and dropped
  connections are retried with capped exponential backoff and jitter. If the
  budget runs out you get `HubUnavailableError`, not an empty list or a 404.
  `PrefsBlobSync.pull()` follows the same rule: `null` means at least one
  target answered and none held a readable blob; when no target answered it
  throws `HubUnavailableError`.
  Set `retry: { maxAttempts: Infinity }` to wait forever.
- **Sessions renew themselves.** A 401 triggers one fresh login and a retry.
  `client.onStateChange` and `events.onStateChange` show when it is happening.
- **Unknown is delivered.** A socket frame or dispatch type this version does
  not model reaches you as `{ type: "unknown", rawType, raw }`.
- **Missed events are replayed.** The event stream remembers the last
  `hub_event` seq and asks the hub to resume from it after every reconnect.
  If the gap is older than the hub keeps (72 hours) you get
  `replay_unavailable`. Register the app profile before `connect()`: the hub
  only pushes and replays events on a socket opened by a registered app.
- **The seed stays with you.** No call sends a seed or private key anywhere.

## Conformance

Every signed byte sequence is checked against the shared wire vectors in
Wavvon-server (`crates/identity/wire-vectors.json`): the auth challenge, the
Ed25519 dispatch signature, the outgoing-webhook HKDF + HMAC, the DH key
record and the voice key wrap and packet seal. CI reads them
from Wavvon-server at commit `78ff4aab3ba905ef4480d02d47f24d63762cc697`, a pin
moved on purpose when the vectors change.

The REST types were generated from Wavvon-docs at the commit in
[src/generated/SPEC_COMMIT](src/generated/SPEC_COMMIT).

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
