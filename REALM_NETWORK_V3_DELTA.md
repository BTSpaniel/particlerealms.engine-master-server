<!--
SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>

SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
-->

# Realm Network V3 Raspberry Pi deployment delta

This ledger accumulates every server-side change for the Realm Network upgrade.
Nothing in this file authorizes deployment. Only the server owner performs the
single physical Raspberry Pi cutover after the V3 protocol and local evidence
are frozen.

## Immutable deployment constraints

- `/v1` and `/v2` remain operational and wire-compatible.
- V3 is additive and advertised only by a signed manifest.
- A client may use V2 when V3 is not advertised. A bad V3 signature, trust
  root, version, or pin is an integrity failure and must not downgrade.
- The relay stays stateless and bounded: no Realm identity authority,
  Chronicle, Capsule, branch, organization, or durable Atlas. Its rendezvous,
  State Channel, Atlas, and TURN surfaces keep nothing on disk.
- The settlement ledger (`Masterserver/settlement`, r9) is the one durable
  component. It is off unless its configuration is named, and its SQLite
  database lives only in the service's state directory
  (`/var/lib/particle-masterserver`), never in an archive.
- Signing keys remain external under `/etc/particle-masterserver/` and never
  enter a deployment archive.
- No intermediate deployment occurs. All rows below ship in one maintenance
  window or not at all.

## Accumulated code and configuration delta

| Area | Planned additive change | Status |
|---|---|---|
| Signed manifest | Advertise V3 capabilities and endpoints behind `PARTICLE_ADVERTISE_V3` | Implemented; V3 source/deployment default enabled; signed-selection browser tests pass |
| Admission | Add bounded V3 admission while retaining V1/V2 handlers | Implemented; grant/manifest binding verified |
| Rendezvous | Add opaque V3 signaling/session negotiation | Implemented; 128-client local gate passed |
| State Channels | Add default-on, authenticated SSE/HTTP transport with signed route/role leases and bounded in-memory replay | Implemented; focused server and browser gates pass |
| Atlas | Optional signed, bounded, in-memory TTL advertisements | Implemented; disabled by default |
| Node mesh | Propagate bounded V3 advertisements with membership-epoch checks | Implemented; signature, epoch, replay, TTL, and capacity tests pass |
| Health | Expose V3 readiness reasons without leaking secrets | Implemented |
| Metrics | Add V3 admission, advertisement, rejection, queue, and latency metrics | Implemented; exercised by local gate |
| Abuse limits | Add finite global/per-principal V3 rate, size, queue, and TTL limits | Implemented; focused and full suites pass |
| Connectivity | Add managed TURN plus preserved fail-closed legacy and direct/STUN-only rollback modes | r7 deployment selects Cloudflare TURN when the owner supplies the backend credentials; r8 gives V3 grants the same ICE configuration at `POST /v3/turn` |
| Deployment | Update env example, systemd/Cloudflare guidance, locks only if required | Implemented under `deployment/realm-network-v3`; final archive pending |
| Rollback | Restore the backed-up provider/readiness environment byte-faithfully and darken only V3 exposure | Implemented and covered by provider-fidelity and dark-by-default tests |
| Settlement | Run the Particle settlement ledger in the Masterserver process: opt-in config and service key, SQLite ledger in the state directory, its own rate budgets and edge rules | r9; the ledger suite moved with it and passes in the Masterserver suite |

## Frozen Realm Network Alpha server contract

Freeze identifier: `realm-network-r9-alpha-2026-10-24`. It supersedes
`realm-network-r8-alpha-2026-10-24` (never deployed) and
`realm-network-r7-alpha-2026-08-02`. It differs from r7 in three ways: State
Channel message version 2 (below), which the source tree has carried since
2026-08-08 and current clients send; `POST /v3/turn`; and the opt-in
settlement surface `/api/currency/v1`.

Changes to the contract below require a new freeze identifier, complete local
gates, source-bound test receipt, and rebuilt deployment archive. Deployment
scripts and documentation may change without altering this wire contract.

- Discovery/status: `GET /status`, `GET /v3/status`, signed
  `GET /v2/manifest`, and signed `GET /v3/manifest`.
- V3 HTTP: `POST /v3/admission`, `POST /v3/turn`, optional `POST /v3/atlas`,
  optional `POST /v3/atlas/query`, and `POST /v3/state-channels/lease`.
- V3 TURN: `POST /v3/turn` takes exactly `{grant, publicKeyHex}`, where the
  grant is a valid V3 admission grant for that key (any capabilities), and
  returns what `/v2/turn` returns for a V2 grant: the managed, legacy, or
  direct ICE configuration. Each endpoint refuses the other version's grant.
  The two share one per-address and process-wide TURN budget. The signed V3
  manifest names the endpoint as `endpoints.turnV3`; a client asks nothing of
  a server whose manifest does not.
- State Channel HTTP/SSE: authenticated `GET` event and snapshot routes plus
  role-restricted `POST` intent/message routes under
  `/_api/state-channels/v1/{channelId}` using `particle-state-channel/1`.
  Messages are version 1 or version 2 (`particle-state-channel-message/2`,
  with bounded ids, client ids, revisions, epochs, and timestamps). Leases name
  the accepted versions as `messageVersions`, event streams as
  `X-Particle-State-Message-Versions`, and the V3 manifest as the capability
  `stateChannelMessageVersions` (`[2, 1]`).
- Settlement (optional): `GET /api/currency/v1/status` and
  `GET /api/currency/v1/supply` (signed by the settlement service key), and the
  ledger's Passport-signed `POST` actions under `/api/currency/v1/` (wallet,
  transfers, compute jobs, hosting, resources, demand, and exchange). The routes
  exist only while `PARTICLE_SETTLEMENT_CONFIG_FILE` names an enabled settlement
  object; without it the public surface is exactly r8's. Every settlement
  request passes a per-address and a process-wide budget of its own.
- V3 WebSocket: `/v3/ws` using `particle-session/3` and
  `particle-rendezvous/3`.
- Session state machine: `HELLO`, `CHALLENGE`, `PROVE`, `SESSION_READY`,
  `PING`, `ATTACH_ROUTE`, `DETACH_ROUTE`, `DISCOVER`, `RENDEZVOUS`, and
  `RENDEZVOUS_ACK`.
- Trust: P-256 ECDSA raw `r||s` signatures over canonical JSON, explicit
  server-key pins, signed manifest binding, and signed short-lived admission.
- Downgrade: V2 is selected only when the valid signed V2 advertisement has no
  V3 marker. Any advertised V3 signature, endpoint, trust-root, or pin failure
  is fatal and cannot retry as V2.
- Atlas: signed `particle-atlas-advertisement/3` records; SHA-256 scope and
  record identifiers; opaque ciphertext; bounded TTL, payload, global count,
  per-scope count, and request rates; process-memory-only storage.
- Node mesh: existing authenticated `particle-node/1` may carry bounded
  `ATLAS_PUBLISH` envelopes containing `originNodeId`, `membershipEpoch`, and
  the signed record. V3 rendezvous payloads are not mesh-replicated.
- State: the service remains non-durable for Realm data. The State Channel
  broker holds only bounded in-memory replay and the latest projection. It
  never persists identities, Chronicle, Capsules, branches, organizations,
  Atlas records, or application authority state. The settlement ledger, when
  configured, persists only currency records (outputs, transactions, jobs,
  leases, windows, and their checks) in its SQLite database, with append-only,
  checksummed migrations. The signed manifests keep `stateless: true` and
  `persistentRealmState: false`: deployed clients require both, and both
  describe the relay surfaces above, which settlement does not change.
- Rollback: `PARTICLE_ADVERTISE_V3=false` hides every V3 endpoint and marker
  while leaving V1/V2 operational.

Frozen V3-specific configuration keys:

- `PARTICLE_TURN_DISABLED`
- `PARTICLE_PUBLIC_V3_WS_URL`
- `PARTICLE_ADVERTISE_V3`
- `PARTICLE_V3_ATLAS_ENABLED`
- `PARTICLE_V3_ATLAS_MESH_ENABLED`
- `PARTICLE_V3_MAX_ATLAS_RECORDS`
- `PARTICLE_V3_MAX_ATLAS_RECORDS_PER_SCOPE`
- `PARTICLE_V3_MAX_ATLAS_PAYLOAD_BYTES`
- `PARTICLE_V3_ATLAS_MAX_TTL_SECONDS`
- `PARTICLE_V3_ATLAS_RATE_BURST`
- `PARTICLE_V3_ATLAS_RATE_PER_SECOND`
- `PARTICLE_STATE_SSE`
- `PARTICLE_PUBLIC_STATE_SSE_URL`
- `PARTICLE_STATE_SSE_LEASE_TTL_SECONDS`
- `PARTICLE_STATE_SSE_MAX_CHANNELS`
- `PARTICLE_STATE_SSE_MESSAGES_PER_CHANNEL`
- `PARTICLE_STATE_SSE_MAX_MESSAGE_BYTES`
- `PARTICLE_STATE_SSE_MAX_CONNECTIONS`
- `PARTICLE_STATE_SSE_RESERVED_CONNECTIONS`
- `PARTICLE_STATE_SSE_MAX_CONNECTIONS_PER_KEY`
- `PARTICLE_STATE_SSE_MAX_CONNECTIONS_PER_LEASE`
- `PARTICLE_STATE_SSE_MAX_CONNECTIONS_PER_ROUTE`
- `PARTICLE_STATE_SSE_MAX_CONNECTIONS_PER_EDGE`
- `PARTICLE_STATE_SSE_HEARTBEAT_SECONDS`
- `PARTICLE_STATE_SSE_CHANNEL_IDLE_SECONDS`
- `PARTICLE_STATE_SSE_RATE_BURST`
- `PARTICLE_STATE_SSE_RATE_PER_SECOND`
- `PARTICLE_SETTLEMENT_CONFIG_FILE`
- `PARTICLE_SETTLEMENT_KEY_FILE`
- `PARTICLE_SETTLEMENT_RATE_BURST`
- `PARTICLE_SETTLEMENT_RATE_PER_SECOND`
- `PARTICLE_SETTLEMENT_GLOBAL_BURST`
- `PARTICLE_SETTLEMENT_GLOBAL_PER_SECOND`

The shared frame, JSON, admission, queue, readiness, signing, and node-mesh
limits also apply. Configuration fails fast when Atlas mesh dependencies are
incoherent or the advertised ciphertext maximum cannot fit its signed hex
envelope inside the frame budget.

The r9 production selection, as r7's did, enables V3 and State Channel SSE by default and uses managed Cloudflare
TURN when the owner supplies the backend-only key pair. Preflight remains
fail-closed: a relay-required cutover cannot proceed with missing, partial, or
unhealthy provider credentials. Direct/STUN-only mode remains an explicit
rollback/diagnostic choice rather than the zero-setup production default.

Optional Cloudflare Realtime remains supported. A complete
backend-only `PARTICLE_CLOUDFLARE_TURN_KEY_ID` and
`PARTICLE_CLOUDFLARE_TURN_API_TOKEN` pair takes strict precedence; partial
configuration fails startup and provider failure cannot fall back to the
preserved coturn/static values. `PARTICLE_CLOUDFLARE_TURN_TIMEOUT_SECONDS` is
bounded from 0.1 to 15 seconds, while managed credential TTL is bounded from
300 to 86400 seconds. The upstream host/path is fixed, redirects and ambient
proxies are rejected, responses are size/schema/host/URL bounded, port 53 is
removed, and issued coverage retains UDP 3478 plus TLS/TCP 443. This changes no
V1/V2/V3 wire envelope; `/v2/turn` keeps its existing admitted-client response.

Freeze-blocking adversarial cases are covered: minimum manifest TTL binding,
Atlas rejected-scope memory exhaustion, Atlas mesh dependency contradictions,
maximum Atlas payload transport, V3 origin denial, proof timeout, strict
frame/JSON rejection, independent admission/Atlas rate limits, and readiness.

## Freeze gate before packaging

- [x] All 18 public client contracts are version-frozen as V1.
- [x] Existing Masterserver tests remain green (r7: 233/233 locally; r8, with
  the `/v3/turn` and edge-rule tests: 248/248; r9, with the settlement ledger's
  suite: 597/597).
- [x] V1/V2 compatibility tests pass unchanged.
- [x] V3 unit, integration, node-mesh, abuse, and rollback tests pass.
- [x] The loopback V3 128-client load gate passes (r7: 2,432/2,432 relays in
  20.063 seconds; r8 and r9: recorded in their source-bound test receipts).
- [ ] The user-operated 128-client one-hour Pi gate passes after cutover.
- [x] Environment and proxy deltas are complete and secret-free.
- [x] Preflight, staged install, smoke, and rollback scripts pass locally.
- [ ] The server owner receives one checksummed archive and one runbook.

## Physical deployment status

**Not deployed from this workspace.** The complete release can be built and
verified locally, but only the server owner can perform the credentialed Pi and
Cloudflare cutover. `PARTICLE_ADVERTISE_V3=false` remains the emergency V3-dark
rollback while V1 and V2 stay operational.
