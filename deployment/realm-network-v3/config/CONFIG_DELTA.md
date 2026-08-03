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

Release `2026.08.02-r7` selects `--turn-mode cloudflare`. The copied environment
therefore receives `PARTICLE_TURN_DISABLED=false` and
`PARTICLE_READINESS_REQUIRE_TURN=true`. Preflight requires a complete managed
provider key pair and a successful bounded credential-generation probe before
the owner can cut over.

The selection is mandatory and explicit. `--turn-mode cloudflare` preserves
the strict managed-provider validation and bounded credential-generation
probe. `--turn-mode legacy` requires Cloudflare fields to be absent and a valid
legacy configuration. Disabled mode remains available for explicit rollback
or diagnosis but is not the r7 production selection.

The existing systemd unit is reinstalled from
`Masterserver/systemd/particle-masterserver.service`. Its one-worker, queue,
frame, concurrency, memory, task, descriptor, syscall, and filesystem limits
already cover V3. No new write path is granted.

The existing Cloudflare Tunnel ingress file requires no change: its public
hostname catch-all forwards `/v3/*`, and its exact `/v2/node` denial remains
ahead of that catch-all. Apply the seven route-class rules in
`cloudflare-waf-v3-rules.json` through the existing zone-management process.
Cloudflare only controls the HTTP upgrade; application frame, signature,
queue, replay, and rate limits remain authoritative after a WebSocket upgrade.

R7 also enables `PARTICLE_STATE_SSE=true`. The signed manifests advertise the
lease endpoint and SSE base URL only while V3 is advertised. Nginx forwards
`/_api/state-channels/v1/` with buffering and caching disabled. The broker is
bounded, in-memory, and non-durable; it adds no filesystem or database write
path. `PARTICLE_ADVERTISE_V3=false` makes the lease and SSE routes dark while
V1/V2 remain active.

The frozen Linux aarch64 dependency choices are:

- CPython 3.12: `requirements-pi.lock`.
- CPython 3.13: `requirements.lock` plus
  `requirements-pi313-uvloop.lock`.

Installation uses `--require-hashes --only-binary=:all:` and rejects every
other Python ABI. No secret value is required in a new template. Existing
values required by preflight are the external P-256 signing-key path and
metrics token. A relay provider is required only when the explicit selection is
`cloudflare` or `legacy`; the r7 selection requires the Cloudflare pair.

Rollback does not reuse the cutover TURN selector. It copies the backed-up
environment byte-for-byte and changes only `PARTICLE_ADVERTISE_V3`,
`PARTICLE_V3_ATLAS_ENABLED`, and `PARTICLE_V3_ATLAS_MESH_ENABLED` to `false`.
The prior disabled/readiness flags and every Cloudflare or legacy provider
field therefore retain their exact pre-cutover bytes and authority.
