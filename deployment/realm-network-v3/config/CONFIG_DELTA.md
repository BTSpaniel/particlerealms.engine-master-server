<!--
SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>

SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
-->

# Frozen Pi configuration delta

The source archive contains no credentials or persistent keys. The cutover
merges `realm-network-v3.env.delta` into a copied
`/etc/particle-masterserver.env`; all unknown V1/V2, TURN, mesh, origin, and
secret values are preserved byte-for-byte. The public V3 WebSocket URL and the
advertisement decision are mandatory cutover arguments, so neither is a
placeholder in source control.

Release `2026.10.24-r8`, as r7 did, selects `--turn-mode cloudflare`. The copied environment
therefore receives `PARTICLE_TURN_DISABLED=false` and
`PARTICLE_READINESS_REQUIRE_TURN=true`. Preflight requires a complete managed
provider key pair and a successful bounded credential-generation probe before
the owner can cut over.

The selection is mandatory and explicit. `--turn-mode cloudflare` preserves
the strict managed-provider validation and bounded credential-generation
probe. `--turn-mode legacy` requires Cloudflare fields to be absent and a valid
legacy configuration. Disabled mode remains available for explicit rollback
or diagnosis but is not the r8 production selection.

The existing systemd unit is reinstalled from
`Masterserver/systemd/particle-masterserver.service`. Its one-worker, queue,
frame, concurrency, memory, task, descriptor, syscall, and filesystem limits
already cover V3. R9 grants one write path, the state directory
`/var/lib/particle-masterserver` (`StateDirectory=`, mode 0700), which only the
opt-in settlement ledger uses.

The existing Cloudflare Tunnel ingress file requires no change: its public
hostname catch-all forwards `/v3/*` and `/api/currency/v1/*`, and its exact
`/v2/node` denial remains ahead of that catch-all. Apply the ten route-class
rules in `cloudflare-waf-v3-rules.json` (r8 adds `particle-v3-turn`; r9 adds
`particle-settlement-api` and `particle-settlement-method-boundary`) through
the existing zone-management process.
Cloudflare only controls the HTTP upgrade; application frame, signature,
queue, replay, and rate limits remain authoritative after a WebSocket upgrade.

R7 also enables `PARTICLE_STATE_SSE=true`. The signed manifests advertise the
lease endpoint and SSE base URL only while V3 is advertised. Nginx forwards
`/_api/state-channels/v1/` with buffering and caching disabled. The broker is
bounded, in-memory, and non-durable; it adds no filesystem or database write
path. `PARTICLE_ADVERTISE_V3=false` makes the lease and SSE routes dark while
V1/V2 remain active.

R8 adds `POST /v3/turn` and needs no new configuration: it uses the TURN
selection, provider, TTL, and rate settings of `/v2/turn`, and the two share
one per-address and process-wide budget. It goes dark with the rest of V3 when
`PARTICLE_ADVERTISE_V3=false`.

R9 can run the settlement ledger in the same process. The delta does not turn
it on: the owner adds `PARTICLE_SETTLEMENT_CONFIG_FILE` and
`PARTICLE_SETTLEMENT_KEY_FILE` after cutover (RUNBOOK section 9). Both name
files under `/etc/particle-masterserver/`, outside the archive. The config's
`databasePath` must lie in the state directory, which is the only path the unit
can write.

The frozen Linux aarch64 dependency choices are:

- CPython 3.12: `requirements-pi.lock`.
- CPython 3.13: `requirements.lock` plus
  `requirements-pi313-uvloop.lock`.

Installation uses `--require-hashes --only-binary=:all:` and rejects every
other Python ABI. No secret value is required in a new template. Existing
values required by preflight are the external P-256 signing-key path and
metrics token. A relay provider is required only when the explicit selection is
`cloudflare` or `legacy`; the r8 selection requires the Cloudflare pair.

Rollback does not reuse the cutover TURN selector. It copies the backed-up
environment byte-for-byte and changes only `PARTICLE_ADVERTISE_V3`,
`PARTICLE_V3_ATLAS_ENABLED`, and `PARTICLE_V3_ATLAS_MESH_ENABLED` to `false`.
The prior disabled/readiness flags and every Cloudflare or legacy provider
field therefore retain their exact pre-cutover bytes and authority.
