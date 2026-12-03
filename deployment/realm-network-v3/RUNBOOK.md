<!--
SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>

SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
-->

# Realm Network V3 one-shot cutover runbook

For the current Ubuntu VPS deployment use [VPS_SETUP.md](VPS_SETUP.md). Server
provisioning and step 10 run on the server only. Both current cutover and rollback
scripts require admission through `storage_guard.py`; historical r9 command
examples below describe the earlier Pi handoff and are not current executable
deployment instructions. Regenerate the source-bound release before deployment.

Before any current cutover, the server owner must inventory enabled optional
Python features and their installed versions on the existing host. Preserve used
features in a separately verified, hash-locked Ubuntu/Pi target profile; otherwise
stop before claiming parity. In particular, the base runtime does not include
OpenCV's optional QR encoder. Payment-request URIs remain available, but three
optional QR skips leave QR generation unqualified and must not be reported as
passing feature coverage. Follow the inventory gate in `VPS_SETUP.md`; do not
install global packages or infer old-Pi capabilities from a fresh VPS.

## Authority and stop conditions

Only the server owner runs the Pi section. Stop before cutover if any command
does not produce the documented PASS result, if the client release does not
already contain the exact signing-root pin printed by preflight, or if the
Cloudflare V3 HTTP rule delta has not been applied, or the managed TURN
credential probe is not healthy. This release uses backend-only Cloudflare
Realtime TURN credentials for zero-setup browser reachability. Never copy
anything from `/etc/particle-masterserver/` into the handoff directory or
archive.

The frozen release identifier in this runbook is `2026.10.24-r9`; it
supersedes the r1 through r8 archives, which must not be deployed. Over r7 it
adds State Channel message version 2 (which current clients send),
`POST /v3/turn` (the `/v2/turn` ICE configuration for V3 grants) with its edge
rule, and the opt-in settlement ledger (section 9), which runs in the same
process with its own state directory and edge rules. The
frozen public endpoint is
`wss://discovery.particlerealms.online/v3/ws`. If the final release identifier
changes, use the identifier printed by its archive manifest consistently.

## 1. Local evidence and immutable archive

Run from the root of the full Particle Realms checkout:

```powershell
$version = "2026.10.24-r9"
$output = "C:\realm-network-v3-release-r9"
New-Item -ItemType Directory -Path $output -ErrorAction Stop
python Masterserver/deployment/realm-network-v3/record_local_tests.py --output "$output\realm-network-v3-$version-test-receipt.json"
python Masterserver/deployment/realm-network-v3/build_release.py --version $version --test-receipt "$output\realm-network-v3-$version-test-receipt.json" --output-dir $output
```

Expected output:

```text
Realm Network V3 test receipt: PASS
Source digest: 64 lowercase hexadecimal characters
Receipt: C:\realm-network-v3-release-r9\realm-network-v3-2026.10.24-r9-test-receipt.json
Realm Network V3 release archive: C:\realm-network-v3-release-r9\particle-masterserver-realm-network-v3-2026.10.24-r9.tar.gz
SHA-256: 64 lowercase hexadecimal characters
Manifest: C:\realm-network-v3-release-r9\particle-masterserver-realm-network-v3-2026.10.24-r9.manifest.json
Checksum file: C:\realm-network-v3-release-r9\particle-masterserver-realm-network-v3-2026.10.24-r9.sha256
```

The receipt includes `masterserver-pytest`, `mesh-evidence-pytest`,
`live-v3-browser-gate`, `embedded-v3-browser-runtime`,
`embedded-r7-endpoint-runtime`,
`explicit-no-turn-browser-gate`,
`post-cutover-local-smoke`, and
`local-v3-128-gate`, all with return code zero, and attests
`physicalPiContacted: false`.

The explicit no-TURN Chromium gate must contain the exact success line
`tests/network/no-turn-browser-test.html: PASSED 15 checks passed`. Receipt,
internal release manifest, and external archive manifest use their `/2` schema
and bind SHA-256 evidence for the V3 daemon and fallback path, lazy route
leases, lifecycle-aware mesh transport, signed authority coordination,
embedded-node election, guarded syscalls, AGI integration, and their focused
browser gates. The client files are evidence inputs only; the complete browser
OS is not added to the Pi archive.

The R7 endpoint gate must contain the exact success line
`tests/network/particle-endpoint-r7-runtime-test.html: PASSED 11 R7 endpoint checks passed`.
It binds protocol negotiation, endpoint reachability, default SSE leases, and
verified multi-provider swarm retry/cache behavior into the release receipt.

Transfer the `.tar.gz`, `.manifest.json`, and `.sha256` files by the owner's
normal authenticated administrative channel beneath
`/var/cache/particle-masterserver/handoff` on the Pi. Deliver the archive's
64-character SHA-256 to the owner through a separate authenticated channel;
the adjacent checksum and manifest travel with the archive and are not an
independent trust anchor. Do not transfer the local receipt separately; its
verified copy is already inside the archive.

## 2. Install admission controls and verify without extracting

Before receiving the handoff, install `storage_guard.py` and
`release_admission.py` from a separately authenticated checkout at the approved
revision. Never install either control from the candidate archive:

```bash
sudo install -d -o root -g root -m 0755 /usr/local/lib/particle-masterserver
sudo install -o root -g root -m 0755 deployment/realm-network-v3/storage_guard.py /usr/local/lib/particle-masterserver/storage_guard.py
sudo install -o root -g root -m 0755 deployment/realm-network-v3/release_admission.py /usr/local/lib/particle-masterserver/release_admission.py
sudo install -d -o root -g particle -m 2750 /var/cache/particle-release-admission
```

Set the raw archive path and the digest received independently. This optional
preview hashes bytes only; it does not extract or execute the candidate. The
preinstalled admission control repeats the check against a root-owned snapshot
before it extracts anything.

```bash
PARTICLE_RELEASE_ARCHIVE=/var/cache/particle-masterserver/handoff/particle-masterserver-realm-network-v3-2026.10.24-r9.tar.gz
PARTICLE_RELEASE_ARCHIVE_SHA256=replace-with-64-lowercase-hex-from-independent-channel
printf '%s  %s\n' "$PARTICLE_RELEASE_ARCHIVE_SHA256" "$PARTICLE_RELEASE_ARCHIVE" | sha256sum --check --strict
```

Do not run `tar`, a verifier, preflight, or cutover from the handoff tree. The
admission control rejects a digest mismatch, archive links and special files,
unsafe paths, duplicate members, set-id members, and oversized input before
candidate execution. Candidate inventory verification still rejects missing,
extra, changed, key-like, or private-key files after archive authentication.

## 3. Install managed TURN credentials and apply the edge delta

Use `scripts/configure_cloudflare_turn.py` through its hidden prompts to install
the server owner's Cloudflare Realtime TURN key ID and API token into the
external environment file. The values are never command-line arguments,
printed output, or archive content. The mandatory cutover argument
`--turn-mode cloudflare` writes `PARTICLE_TURN_DISABLED=false` and
`PARTICLE_READINESS_REQUIRE_TURN=true` into the staged environment.

Use the existing authenticated zone-management process to apply all ten rules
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
: "${PARTICLE_PREFLIGHT_PEAK_BYTES:?Set the admitted archive snapshot and extraction peak}"
TRUSTED_DEPLOY=/usr/local/lib/particle-masterserver
sudo /usr/bin/python3 -I -B "$TRUSTED_DEPLOY/storage_guard.py" \
  --policy /etc/particle-masterserver/storage-policy.json \
  --planned-bytes "$PARTICLE_PREFLIGHT_PEAK_BYTES" \
  --log-name deployment --max-seconds 1800 -- \
  /usr/bin/python3 -I -B "$TRUSTED_DEPLOY/release_admission.py" \
  --archive "$PARTICLE_RELEASE_ARCHIVE" \
  --archive-sha256 "$PARTICLE_RELEASE_ARCHIVE_SHA256" \
  --version 2026.10.24-r9 --action preflight -- \
  --profile pi-aarch64 --mode upgrade --turn-mode cloudflare
```

Expected final output:

```text
Preflight: PASS: managed Cloudflare TURN is authoritative
Preflight: PASS: Cloudflare TURN credential generation is healthy
Preflight complete: PASS
Signing-key pin (public): 64 lowercase hexadecimal characters
No files, packages, services, firewall rules, or Pi state were modified.
```

Admission creates a root-only authenticated extraction under the registered
cache root. Candidate preflight then reads the external environment and performs
one bounded provider probe without printing credentials or modifying Pi state.

Before continuing, compare that pin character-for-character with the pin in
the already-released dual-stack client trust configuration. A mismatch is a
hard stop; do not activate V3 and do not infer trust from the online manifest.

## 5. Perform the one-shot cutover

```bash
: "${PARTICLE_DEPLOY_PEAK_BYTES:?Set the admitted conservative additional peak bytes}"
TRUSTED_DEPLOY=/usr/local/lib/particle-masterserver
sudo /usr/bin/python3 -I -B "$TRUSTED_DEPLOY/storage_guard.py" \
  --policy /etc/particle-masterserver/storage-policy.json \
  --planned-bytes "$PARTICLE_DEPLOY_PEAK_BYTES" \
  --log-name deployment --max-seconds 1800 -- \
  /usr/bin/python3 -I -B "$TRUSTED_DEPLOY/release_admission.py" \
  --archive "$PARTICLE_RELEASE_ARCHIVE" \
  --archive-sha256 "$PARTICLE_RELEASE_ARCHIVE_SHA256" \
  --version 2026.10.24-r9 --action cutover -- \
  --profile pi-aarch64 --mode upgrade \
  --public-v3-ws-url wss://discovery.particlerealms.online/v3/ws \
  --advertise-v3 true \
  --turn-mode cloudflare \
  --atlas-enabled true \
  --atlas-mesh-enabled false
```

The script installs hash-locked dependencies in
`/opt/.particle-masterserver-stage-2026.10.24-r9` while V1/V2 are still live,
backs up the current app and configuration under a UTC timestamp in
`/var/backups/particle-masterserver`, stops only the masterserver, swaps both
directories with same-filesystem renames, restarts, and runs the smoke suite.
It does not change a Cloudflare account, coturn, firewall, persistent keys, or
secrets. The secret-free delta enables V3 and the TURN readiness requirement,
while the credential pair remains in the owner's external environment.

Expected final output:

```text
Realm Network V3 post-cutover smoke: PASS
Checks: V1, V2, signed pins, connectivity, metrics, reconnect, two-client, V3 fail-closed, V3 TURN, State Channel SSE, Atlas
Connectivity mode: cloudflare
Cutover complete: PASS
Release version: 2026.10.24-r9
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
second immutable receipt without displaying credentials. Set
`PARTICLE_ADMITTED_BUNDLE_ROOT` to the retained bundle path recorded by the
release admission control:

```bash
: "${PARTICLE_ADMITTED_BUNDLE_ROOT:?Set the retained authenticated bundle root}"
sudo /opt/particle-masterserver/.venv/bin/python \
  /opt/particle-masterserver/deployment/realm-network-v3/scripts/post_deploy_smoke.py \
  --bundle-root "$PARTICLE_ADMITTED_BUNDLE_ROOT" \
  --expect-v3 true \
  --expect-atlas true \
  --expect-turn-mode cloudflare \
  --receipt "/var/backups/particle-masterserver/post-cutover-$(date -u +%Y%m%dT%H%M%SZ).json"
```

Expected output:

```text
Realm Network V3 post-cutover smoke: PASS
Checks: V1, V2, signed pins, connectivity, metrics, reconnect, two-client, V3 fail-closed, V3 TURN, State Channel SSE, Atlas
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
cd "$PARTICLE_ADMITTED_BUNDLE_ROOT"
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

## 9. Optional: the settlement ledger

The Particle settlement ledger (`Masterserver/settlement`) can run in the
Masterserver process. It stays off until its configuration is named, and while
it is off the service keeps no durable state. When on, it is the one durable
store: a SQLite database in WAL mode in the service's state directory,
`/var/lib/particle-masterserver`. systemd creates that directory for the
`particle` user (`StateDirectory=`), and it is the only path the unit can
write. The ledger serves `/api/currency/v1/*` under its own per-address and
process-wide budgets; the edge rules `particle-settlement-api` and
`particle-settlement-method-boundary` in `cloudflare-waf-v3-rules.json` bound
the same path at Cloudflare.

Enable it after a passing cutover:

1. Create the settlement service key, apart from the node signing key:

   ```bash
   sudo -u particle /opt/particle-masterserver/.venv/bin/python /opt/particle-masterserver/generate_signing_key.py --output /etc/particle-masterserver/settlement-signing-key.pem
   ```

   The generator writes the key with mode 0600.

2. Write `/etc/particle-masterserver/settlement.json`, owned by `particle`
   with mode 0600. It holds one JSON object in the settlement section format:
   `enabled: true`, `networkId`, `databasePath`
   (`/var/lib/particle-masterserver/settlement.sqlite3`), `asset`,
   `treasuryPassportId`, `genesisAmount`, `policy`, `operators`,
   `transfersEnabled`, `computeEnabled`, and optionally `prs`. There are no
   default funds, prices, or operators. The network id, asset, treasury,
   genesis amount, and service key are fixed at the first start; a later
   change stops the service (`immutable-genesis-config-changed`).

3. Add two lines to `/etc/particle-masterserver.env`:

   ```text
   PARTICLE_SETTLEMENT_CONFIG_FILE=/etc/particle-masterserver/settlement.json
   PARTICLE_SETTLEMENT_KEY_FILE=/etc/particle-masterserver/settlement-signing-key.pem
   ```

   The budgets default to a burst of 120 and 10 requests per second per
   address, and 512 and 64 per second for the process
   (`PARTICLE_SETTLEMENT_RATE_BURST`, `PARTICLE_SETTLEMENT_RATE_PER_SECOND`,
   `PARTICLE_SETTLEMENT_GLOBAL_BURST`, `PARTICLE_SETTLEMENT_GLOBAL_PER_SECOND`).

4. Run the preflight (section 4). It checks that both files are regular files
   under `/etc/particle-masterserver` with mode 0600 or 0640, that the key is
   P-256 and is not the node key, and that `databasePath` lies directly in the
   state directory. Then restart and check the signed status:

   ```bash
   sudo systemctl restart particle-masterserver
   curl -fsS http://127.0.0.1:8080/api/currency/v1/status
   ```

   Clients need the service URL, the `networkId`, and the
   `servicePublicKeyHex` this status reports.

Back up the ledger before every cutover or rollback. SQLite's backup API copies
a consistent snapshot while the service runs:

```bash
sudo /opt/particle-masterserver/.venv/bin/python -c "import sqlite3,sys; sqlite3.connect(sys.argv[1]).backup(sqlite3.connect(sys.argv[2]))" /var/lib/particle-masterserver/settlement.sqlite3 /var/backups/particle-masterserver/settlement-$(date -u +%Y%m%dT%H%M%SZ).sqlite3
```

Cutover and rollback never touch `/var/lib/particle-masterserver`, so the
ledger outlives both. A rollback restores the environment file from before the
cutover, which turns settlement off again if it was enabled later. Schema
migrations only add, and a release refuses a ledger that a newer release has
migrated (`DatabaseSchemaTooNewError`): roll the ledger back from its backup
together with the release.
