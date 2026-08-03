<!--
SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>

SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
-->

# Realm Network V3 one-shot cutover runbook

## Authority and stop conditions

Only the server owner runs the Pi section. Stop before cutover if any command
does not produce the documented PASS result, if the client release does not
already contain the exact signing-root pin printed by preflight, or if the
Cloudflare V3 HTTP rule delta has not been applied, or the managed TURN
credential probe is not healthy. This release uses backend-only Cloudflare
Realtime TURN credentials for zero-setup browser reachability. Never copy
anything from `/etc/particle-masterserver/` into the handoff directory or
archive.

The frozen release identifier in this runbook is `2026.08.02-r7`; it
supersedes the r1 through r6 archives, which must not be deployed. The
frozen public endpoint is
`wss://discovery.particlerealms.online/v3/ws`. If the final release identifier
changes, use the identifier printed by its archive manifest consistently.

## 1. Local evidence and immutable archive

Run from `C:\Coding\game`:

```powershell
$version = "2026.08.02-r7"
$output = "C:\realm-network-v3-release-r7"
New-Item -ItemType Directory -Path $output -ErrorAction Stop
python Masterserver/deployment/realm-network-v3/record_local_tests.py --output "$output\realm-network-v3-$version-test-receipt.json"
python Masterserver/deployment/realm-network-v3/build_release.py --version $version --test-receipt "$output\realm-network-v3-$version-test-receipt.json" --output-dir $output
```

Expected output:

```text
Realm Network V3 test receipt: PASS
Source digest: 64 lowercase hexadecimal characters
Receipt: C:\realm-network-v3-release-r7\realm-network-v3-2026.08.02-r7-test-receipt.json
Realm Network V3 release archive: C:\realm-network-v3-release-r7\particle-masterserver-realm-network-v3-2026.08.02-r7.tar.gz
SHA-256: 64 lowercase hexadecimal characters
Manifest: C:\realm-network-v3-release-r7\particle-masterserver-realm-network-v3-2026.08.02-r7.manifest.json
Checksum file: C:\realm-network-v3-release-r7\particle-masterserver-realm-network-v3-2026.08.02-r7.sha256
```

The receipt includes `masterserver-pytest`, `mesh-evidence-pytest`,
`live-v3-browser-gate`, `embedded-v3-browser-runtime`,
`embedded-r7-endpoint-runtime`,
`explicit-no-turn-browser-gate`,
`post-cutover-local-smoke`, and
`local-v3-128-gate`, all with return code zero, and attests
`physicalPiContacted: false`.

The explicit no-TURN Chromium gate must contain the exact success line
`tests/network/no-turn-browser-test.html: PASSED 13 checks passed`. Receipt,
internal release manifest, and external archive manifest use their `/2` schema
and bind SHA-256 evidence for the V3 daemon and fallback path, lazy route
leases, lifecycle-aware mesh transport, signed authority coordination,
embedded-node election, guarded syscalls, AGI integration, and their focused
browser gates. The client files are evidence inputs only; the complete browser
OS is not added to the Pi archive.

The R7 endpoint gate must contain the exact success line
`tests/network/particle-endpoint-r7-runtime-test.html: PASSED 8 R7 endpoint checks passed`.
It binds protocol negotiation, endpoint reachability, default SSE leases, and
verified multi-provider swarm retry/cache behavior into the release receipt.

Transfer the `.tar.gz`, `.manifest.json`, and `.sha256` files by the owner's
normal authenticated administrative channel into
`/tmp/realm-network-v3-handoff` on the Pi. Do not transfer the local receipt
separately; its verified copy is already inside the archive.

## 2. Verify and extract on the Pi

```bash
cd /tmp/realm-network-v3-handoff
RELEASE=particle-masterserver-realm-network-v3-2026.08.02-r7
sha256sum -c "$RELEASE.sha256"
tar --no-same-owner --no-same-permissions -xzf "$RELEASE.tar.gz"
python3 "$RELEASE/Masterserver/deployment/realm-network-v3/verify_bundle.py" "$PWD/$RELEASE" --expected-version 2026.08.02-r7
```

Expected output:

```text
particle-masterserver-realm-network-v3-2026.08.02-r7.tar.gz: OK
Bundle verification: PASS (version 2026.08.02-r7, N files)
Persistent key policy: PASS (/etc/particle-masterserver is external and absent)
```

`N` is the exact file count embedded in `RELEASE-MANIFEST.json`; the verifier
fails on a missing, extra, changed, linked, set-id, key-like, or private-key
file.

## 3. Install managed TURN credentials and apply the edge delta

Use `scripts/configure_cloudflare_turn.py` through its hidden prompts to install
the server owner's Cloudflare Realtime TURN key ID and API token into the
external environment file. The values are never command-line arguments,
printed output, or archive content. The mandatory cutover argument
`--turn-mode cloudflare` writes `PARTICLE_TURN_DISABLED=false` and
`PARTICLE_READINESS_REQUIRE_TURN=true` into the staged environment.

Use the existing authenticated zone-management process to apply the seven rules
from `config/cloudflare-waf-v3-rules.json`. The Tunnel ingress file does not
change. Confirm the exact `/v2/node` deny remains before the public hostname
catch-all. This manual provider step intentionally has no script because zone
credentials are never accepted by or embedded in the release archive.

Expected result: the provider shows enabled rules for V3 WebSocket upgrades,
admission, Atlas operations, the State Channel lease/SSE routes, and both
method boundaries. Existing V1/V2 rules remain enabled. These are HTTP edge
rules only and have no TURN dependency.

## 4. Run the non-mutating preflight

```bash
sudo bash "$PWD/$RELEASE/Masterserver/deployment/realm-network-v3/scripts/preflight.sh" --bundle-root "$PWD/$RELEASE" --version 2026.08.02-r7 --turn-mode cloudflare
```

Expected final output:

```text
Preflight: PASS: managed Cloudflare TURN is authoritative
Preflight: PASS: Cloudflare TURN credential generation is healthy
Preflight complete: PASS
Signing-key pin (public): 64 lowercase hexadecimal characters
No files, packages, services, firewall rules, or Pi state were modified.
```

Preflight reads the external environment and performs one bounded provider
probe without printing credentials or modifying Pi state.

Before continuing, compare that pin character-for-character with the pin in
the already-released dual-stack client trust configuration. A mismatch is a
hard stop; do not activate V3 and do not infer trust from the online manifest.

## 5. Perform the one-shot cutover

```bash
sudo bash "$PWD/$RELEASE/Masterserver/deployment/realm-network-v3/scripts/cutover.sh" \
  --bundle-root "$PWD/$RELEASE" \
  --version 2026.08.02-r7 \
  --public-v3-ws-url wss://discovery.particlerealms.online/v3/ws \
  --advertise-v3 true \
  --turn-mode cloudflare \
  --atlas-enabled true \
  --atlas-mesh-enabled false
```

The script installs hash-locked dependencies in
`/opt/.particle-masterserver-stage-2026.08.02-r7` while V1/V2 are still live,
backs up the current app and configuration under a UTC timestamp in
`/var/backups/particle-masterserver`, stops only the masterserver, swaps both
directories with same-filesystem renames, restarts, and runs the smoke suite.
It does not change a Cloudflare account, coturn, firewall, persistent keys, or
secrets. The secret-free delta enables V3 and the TURN readiness requirement,
while the credential pair remains in the owner's external environment.

Expected final output:

```text
Realm Network V3 post-cutover smoke: PASS
Checks: V1, V2, signed pins, connectivity, metrics, reconnect, two-client, V3 fail-closed, State Channel SSE, Atlas
Connectivity mode: cloudflare
Cutover complete: PASS
Release version: 2026.08.02-r7
Backup ID: YYYYMMDDTHHMMSSZ
V1/V2 remained active; V3 advertisement is true; Atlas is true.
Connectivity mode: cloudflare
Rollback command: sudo bash /opt/particle-masterserver/deployment/realm-network-v3/scripts/rollback.sh --backup-id YYYYMMDDTHHMMSSZ
```

Record the emitted backup ID exactly. On any failure after the live swap, the
script stops the failed version, restores the prior tree/configuration, starts
V1/V2, and preserves the failed tree under that backup directory.

## 6. Repeat local post-cutover acceptance

This is optional if the embedded cutover smoke passed, but it produces a
second immutable receipt without displaying credentials:

```bash
sudo /opt/particle-masterserver/.venv/bin/python \
  /opt/particle-masterserver/deployment/realm-network-v3/scripts/post_deploy_smoke.py \
  --bundle-root "$PWD/$RELEASE" \
  --expect-v3 true \
  --expect-atlas true \
  --expect-turn-mode cloudflare \
  --receipt "/var/backups/particle-masterserver/post-cutover-$(date -u +%Y%m%dT%H%M%SZ).json"
```

Expected output:

```text
Realm Network V3 post-cutover smoke: PASS
Checks: V1, V2, signed pins, connectivity, metrics, reconnect, two-client, V3 fail-closed, State Channel SSE, Atlas
Connectivity mode: cloudflare
Receipt: /var/backups/particle-masterserver/post-cutover-YYYYMMDDTHHMMSSZ.json
```

The smoke obtains a fresh admission grant, requires the exact two-entry public
STUN allowlist, `mode: direct`, `relayAvailable: false`, and a future expiry.
It also requires `/status` to report `turnMode: direct`. The receipt records
`turnMode: direct`, `relayAvailable: false`, and no TURN provider.

## 7. External edge and Pi resource acceptance

From the trusted administration machine, use the pin from the shipped client
trust configuration, never a pin learned from the live server:

```bash
python tests/network/mesh_test.py --protocol v1 --url wss://discovery.particlerealms.online/v1/ws --project-id realm-v3-edge-v1 --clients 2 --duration 30 --disconnect-every 10
python tests/network/mesh_test.py --protocol v2 --url wss://discovery.particlerealms.online/v2/ws --http-url https://discovery.particlerealms.online --server-key-pin "$PARTICLE_RELEASE_PIN" --project-id realm-v3-edge-v2 --clients 2 --duration 30 --disconnect-every 10
python tests/network/mesh_test.py --protocol v3 --url wss://discovery.particlerealms.online/v3/ws --http-url https://discovery.particlerealms.online --server-key-pin "$PARTICLE_RELEASE_PIN" --project-id realm-v3-edge-v3 --clients 2 --duration 30 --disconnect-every 10
```

Expected result for each command: exit code zero and JSON containing
`"pass": true`, `"clientCount": 2`, and equal positive reconnect attempted and
succeeded counts. The V2/V3 commands fail closed if `PARTICLE_RELEASE_PIN` is
unset, wrong, revoked, or inconsistent with either signed manifest.

Run one browser acceptance from a machine outside the Pi's home network (for
example, a laptop on a cellular hotspot). Open the shipped
`tests/network/mesh-test.html` through its normal HTTP test server, use the
trusted shipped pin and public V2/V3 endpoints, leave forced relay disabled,
and connect two test clients to one fresh private invite. The data channel must
open and messages must pass. Then run the forced-relay/Trickle ICE gate and
require `relayObserved: true`; this is the acceptance proof that restrictive
NAT/firewall paths receive the zero-setup relay benefit.

Only after the owner explicitly closes that rollback window may the old relay
be retired:

```bash
sudo systemctl disable --now coturn
```

Preserve `/etc/turnserver.conf` and the environment backup if immediate rollback
to the old release must retain its previous behavior. Router forwarding and old
TURN DNS can be removed separately after the owner closes that rollback window.

Run the one-hour Pi gate on the Pi against loopback only after the small edge
acceptance passes. Loopback is required because the hardened public edge
intentionally returns 404 for `/metrics`:

```bash
cd "/tmp/realm-network-v3-handoff/$RELEASE"
sudo /opt/particle-masterserver/.venv/bin/python tests/network/mesh_test.py --protocol v3 \
  --url ws://127.0.0.1:8080/v3/ws \
  --http-url http://127.0.0.1:8080 \
  --server-key-pin "$PARTICLE_RELEASE_PIN" \
  --route-secret "$PARTICLE_RELEASE_GATE_ROUTE_SECRET" \
  --clients 128 --duration 3600 --signal-rate 2 --slow-clients 4 \
  --disconnect-every 300 --gate pi-128 \
  --metrics-url http://127.0.0.1:8080/metrics \
  --evidence-signing-key "$PARTICLE_EVIDENCE_SIGNING_KEY" \
  --json-out particle-v3-pi-128-evidence.json
sudo /opt/particle-masterserver/.venv/bin/python tests/network/validate_mesh_evidence.py particle-v3-pi-128-evidence.json --witness-key "$PARTICLE_EVIDENCE_VERIFYING_KEY"
```

All `$PARTICLE_*` values above come from the owner's existing secure release
environment and are never written into this archive. Expected result: both
commands exit zero; the gate evidence has `"pass": true`, 128 clients, at
least 3600 seconds, p95 relay below 250 ms, p99 below 1000 ms, RSS below
512 MiB, average CPU below 80 percent, no restart, and an empty outbound queue.

## 8. Emergency rollback

Use the exact backup ID printed by cutover:

```bash
sudo bash /opt/particle-masterserver/deployment/realm-network-v3/scripts/rollback.sh --backup-id 20260726T180000Z
```

The rollback restores the complete pre-cutover environment and then changes
only `PARTICLE_ADVERTISE_V3`, `PARTICLE_V3_ATLAS_ENABLED`, and
`PARTICLE_V3_ATLAS_MESH_ENABLED` to `false`. Every
`PARTICLE_TURN_DISABLED`, readiness, Cloudflare, legacy URL, and legacy secret
line remains byte-identical to the backup, so the old binary regains the exact
provider selection it had before cutover. Any `/etc/turnserver.conf` backup is
also retained. If a previously required relay was later retired, restore its
service and network rules before relying on it.

Expected final output (with the actual ID):

```text
Rollback complete: PASS
Restored backup ID: 20260726T180000Z
PARTICLE_ADVERTISE_V3=false; V1/V2 ready; V3 manifest is dark (HTTP 404).
Forward release preserved at: /var/backups/particle-masterserver/rollback-forward-20260726T180000Z-YYYYMMDDTHHMMSSZ/forward-app
```

The rollback never deletes either version. If rollback itself cannot start the
old release, its error trap attempts forward recovery using the preserved new
tree and configuration. Inspect `journalctl -u particle-masterserver`, keep V3
dark, and do not make another directory swap until one version passes
`/readyz` and the V1/V2 status assertion.
