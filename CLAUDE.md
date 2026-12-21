# CLAUDE.md

Guidance for working in this repo: `@wavvon/sdk`, the TypeScript SDK for
programs (bots and apps) that talk to a Wavvon hub. The design is
[sdk.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk.md); this is
its tier 1 plus the tier-2 identity layer (control chain, devices, pairing, recovery, backup, home hubs). Hub code lives in
[Wavvon-server](https://github.com/Wavvon/Wavvon-server), the REST spec and
protocol docs in [Wavvon-docs](https://github.com/Wavvon/Wavvon-docs).

## Commands

```sh
npm ci
npm run check        # typecheck + eslint + vitest + build. Must pass before a commit.
npm test             # vitest only
npm run generate -- <path-to-Wavvon-docs> [--ref <git-ref>]   # regenerate REST types
npm run build && npm run smoke:local   # real hub binary, see below
```

Code comments in English, only where the why is not obvious. No comments in
GitHub Actions workflow files: explain choices in the commit message.

## Layers

1. **Generated REST** - `src/generated/schema.d.ts`, from Wavvon-docs
   `openapi.yaml` by `scripts/generate.mjs` (openapi-typescript). Committed.
   `src/generated/SPEC_COMMIT` records the docs commit; `-dirty` means local
   edits. The spec is used as-is: a gap in it is fixed in Wavvon-docs, not
   patched here. Never edit the generated file by hand.
2. **Hand-written core** - `src/`:
   - `auth.ts` challenge rules, login, device identity (subkey cert), verify
     extensions; `pow.ts` the security-level solver; `farm.ts` farm auth url and
     token admission; `rotation.ts` hub key rotation endorsements; `retry.ts` backoff; `client.ts`
     `WavvonClient` (openapi-fetch with a custom fetch that adds the bearer,
     retries and re-authenticates on 401), capabilities, app registration,
     polling, `socketUrl()` for a socket opened elsewhere; `pager.ts`; `media.ts`
     the public media URLs; `events.ts` the WebSocket stream and frame types;
     `webhooks.ts` dispatch and outgoing-webhook verification, reply types and
     the Request -> Response handler; `directory.ts` signed listings for a
     Wavvon directory (the same bytes the Wavvon clients build);
     multi-device E2E DMs (multi-device-dms.md, sdk-dm.md): `deviceWire.ts` the
     device key record, retirement and idle policy bytes; `deviceKeys.ts`
     `Devices`: this install's random X25519 device key in the `KeyStore`,
     publication on every home hub, seen reports, the idle setting, device
     lists verified client-side (a hub may hide a device, never add one), the
     identity pins (id, chain sequence, head hash) and device pins with their
     notices, and the master's idle limits (signed only when called; reading a list signs, revokes and deletes nothing, it reports); `dm.ts`/`dmCrypto.ts` envelope v3 (body sealed once, one slot
     per device through a ratchet per device pair); `history.ts` the history
     bundle handed over at pairing; `voice.ts` the voice room
     (sdk-voice.md: crypto, keys wrapped to the device each listener joined with, pacing, events), `voiceTransport.ts` the transport
     types, with `voiceTransportBrowser.ts` (native RTCPeerConnection) and
     `voiceTransportWerift.ts` (Node, optional peer dependency loaded on join
     through a variable specifier so no bundler pulls it; `test/voiceBundle.test.ts`
     guards that), `voiceTransportSelect.ts`; `voiceOps.ts` the floor, pins and kick REST calls; `streamRtc.ts` screen shares through the hub and `cameraMesh.ts` peer-to-peer cameras (browser only, both on `rtcSignal.ts`); `voiceSealer.ts` the worker-safe frame sealer (entry `@wavvon/sdk/voice-sealer`, Uint8Array only, guarded by `test/voiceBundle.test.ts`).
   - Tier 2 identity (identity-control.md and its companions): `control.ts` the control chain (records, verification, eras, pins, the fork rule, `compareChains`), `controlRest.ts` reading it from several hubs (rollback refused, hubs behind flagged) and controller candidates, `identityKeys.ts` `IdentityKeys`, this device's key file and every signature the master or a linked device makes (a program identity: one device, no recovery), `identityControl.ts` the actions (home hubs, refresh, transfer), `identityWire.ts` cert, revocation and pairing bytes, `recoveryWire.ts` policy, request, proofs, vouch, cancel, guardian bytes and `RecoveryPhrase`, `webauthn.ts` passkey assertions, `recovery.ts` recovery REST (requester: `RecoveryAttempt`; master: policy, guardians, cancel; friends and admins), `dhScalar.ts` the X25519 scalar of an Ed25519 seed, `ecies.ts` wrapped secrets, `pairing.ts` both sides of pairing, `devices.ts` cert and revocation REST, `backup.ts`/`archive.ts` Argon2id + AES-GCM files, `phrase.ts` BIP39, `handover.ts` web-build handover messages, `homeHub.ts` the home hub list, `prefsBlob.ts` the encrypted prefs blob and `PrefsBlobSync` (any linked device; pull/push protocol, no app state). Nothing here acts on its own: no home hub, policy or transfer happens unless the program calls it. Their REST calls use `hubHttp.ts` (no session: the envelopes are self-authenticating); TOTP, passkey registration, friends and admin decisions need the identity's session and take a `WavvonClient`. Vectors: `test/identityVectors.test.ts`, with `test/controlVectors.ts` rebuilding the vectors' chain.
3. **Conformance** - `test/conformance.test.ts` reads Wavvon-server
   `crates/identity/wire-vectors.json` (default path `../../server/...`, or
   `WAVVON_WIRE_VECTORS`). Strings starting with `@` refer to `fixtures`. It
   is never copied into this repo. Missing file: loud skip locally, failure
   when `CI` is set.

## Rules the SDK must keep (sdk.md §5, §6)

- **Capabilities, never versions.** Gate features on `GET /info`
  `capabilities` and throw `UnsupportedByHubError`. Never compare `version`.
- **429 is "not now", never "no".** Retry 429/5xx/timeouts/network errors with
  capped exponential backoff and jitter. On exhaustion throw
  `HubUnavailableError`; never turn a transient failure into an empty list,
  "not found", or any other definitive answer. A pager page that fails must
  throw, not end the list.
- **Unknown is loud.** Unknown socket frames and dispatch types are delivered
  as an `unknown` variant with the raw payload, never dropped.
- **Re-auth on its own**, with the state observable (`onStateChange`).
- **Auth challenge**: `scheme: "tagged-v2"` -> sign
  `"wavvon/auth-challenge/v2\0" || u32le(len) || server_pubkey || challenge`,
  where `server_pubkey` is the hub's own `GET /info` `public_key`, never a key
  from the challenge response (Wavvon-server#294). `"tagged-v1"` (older hubs)
  -> sign `"wavvon/auth-challenge/v1\0" || challenge`. A missing or any other
  scheme -> `AuthSchemeError`, never a raw signature. The challenge is exactly
  32 bytes.
- **Never send the seed** or any private key anywhere. Never invent a wire
  format: signed bytes come from wire-format.md and the vectors; a new one is
  a server-side change first. Never model a bot as an account or send
  `is_bot`. The identity layer builds and verifies the
  controller-signed envelopes against the control chain, never against a key
  a hub hands over; a device *presents* its subkey cert and the chain, and
  `Dms` is pointed at the hub the program chooses. No backward
  compatibility with pre-control identities. E2E DMs (`dm.ts`,
  `dmCrypto.ts`) never fall back to plaintext: that is the explicit
  `sendPlaintext`.
- **Nothing automatic.** The SDK is a wrapper with no business logic: it
  exposes actions (home hubs, policy, transfer, unlink, idle limits,
  retire) and events, and the program decides when to call them. No default
  value is ever signed, and reading never signs, revokes or deletes.

Code is authoritative over docs. When they disagree, follow the hub code and
report the doc bug to Wavvon-docs.

## Facts verified against the hub that the docs get wrong or omit

- `resume` and `hub_event` push only work on a socket whose identity had an
  app profile **when it connected** (`is_app` is read at connect). Register
  first, then `connect()`.
- The app side of a mini-app sends `app_announce` / `app_dismiss` and talks to
  players with `mini_app_message` + `to_pubkey`. `app_join` is answered by the
  hub, not the app.
- Paging: a bare array plus `limit` (default 100, max 500) and `cursor` = key
  of the previous page's last row; the key differs per endpoint (`code`,
  `public_key`, `id`); channel messages too since Wavvon-server#184.
- Outgoing-webhook HKDF input is the **decoded** secret bytes (the admin sees
  base64url without padding); the HMAC key is the 32 HKDF bytes, not hex.

## Smoke test

`test/smoke.mjs` runs against a real hub (`WAVVON_SMOKE_HUB`,
`WAVVON_SMOKE_INVITE` for an invite whose role grants `apps.register`,
optional `WAVVON_SMOKE_CHANNEL`). `scripts/smoke-local.mjs` boots a hub binary
(`WAVVON_HUB_BIN`, default a sibling Wavvon-server checkout's
`target/debug/wavvon-hub`) on a fresh database in a PostgreSQL docker container
(`WAVVON_PG_CONTAINER`, default `wavvon-pg`), sets up a role, invite and
channel as owner, and runs the smoke. In-process tests have missed every
cross-process bug this project has had: run it when touching auth, the
socket or webhooks.

`test/smoke-voice.mjs` (`npm run smoke:voice`) needs a running hub whose
owner is `WAVVON_SMOKE_SEED` (default `5a` x 32). Two identities share a
room and must open each other's frames byte for byte, then key rotation,
position coalescing and a refused position. Two lessons it carries from the
other SDKs: keep every event that arrives while waiting for
`voice_rtc_answer` (a dropped `voice_key_received` leaves that speaker
unreadable), and send the offer only after ICE gathering is complete (the
hub takes no trickle).

`test/smoke-tier2.mjs` (`npm run smoke:tier2`, after `npm run build`) drives the
tier-2 identity layer against a running hub that is not invite-only (or give
`WAVVON_SMOKE_INVITE`): session adoption, proof of work, a master login with
its chain, no home hub until one is named, pairing, revocation, a recovery
request proven and cancelled by the master, prefs blob sync from both devices,
ratchet DMs between three identities including a linked device, the typed
socket frames, and last a transfer of the master role. It uses fresh random identities and spaces its
requests under the hub's per-IP limiter. Every device of a user reads every
message sent after it was linked, its own other devices' included.

## Git

Work on `develop`; `main` is for releases. Commit in logical steps.

## Releasing

Bump `version` in `package.json` on `develop`, open a PR from `develop` to
`main`; a maintainer merges it. `.github/workflows/release.yml` then runs on
`main`: if tag `v<version>` does not exist yet a `build` job with no
credentials runs the full check and packs the tarball; a separate `publish`
job, the only one holding `id-token: write`, downloads that tarball and
**stages** it on npm with provenance through npm trusted publishing
(no token stored; the trusted publisher on the package settings page may only
`npm stage publish`), tags the commit and creates the GitHub release. The
version goes live only when a maintainer approves it on npmjs.com (Staged
Packages, with 2FA): a compromised CI cannot publish on its own. A version
already on npm is not restaged, only tagged.
