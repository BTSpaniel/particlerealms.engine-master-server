<!--
SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
-->

# Ubuntu VPS deployment

This procedure targets the purchased server. Preparing source and isolated tests
on the development PC does not authorize installing services, firewall rules or
production data on the PC or WSL. Step 10 is executed on the server only.

1. **Use a tested release.** Select Ubuntu 24.04 LTS, x86_64 and CPython 3.12.
   Build a new source-bound receipt/archive after the Linux dependency and
   deployment tests pass. The old r9 archive does not contain these changes.
   The trusted checkout's `verify_bundle.py --expected-ubuntu-lock-sha256`
   checks the extracted canonical lock against an independently verified digest.
   The native install and runtime receipt qualify execution on the target host.
   Ubuntu cutover requires a fresh staged virtual environment for hash-checked
   dependency installation. An existing `.venv` causes cutover to refuse that stage.
   Verify any historical archive against its own frozen source inventory.
   The r9 archive's older client inventory cannot qualify this release.
   Keep one authoritative archive plus the required rollback candidate.
   Before claiming feature parity, inventory the existing server's enabled
   optional Python features and their package versions. Carry every used feature
   into a separately resolved, hash-locked and tested target profile before
   cutover; a fresh VPS cannot infer the old Pi's installed capabilities.
   The base runtime lock omits optional OpenCV (`cv2`): payment requests retain
   their URI but report `qr-encoder-unavailable` without its QR encoder. Three
   optional QR test skips therefore do not qualify QR generation. If the old
   server uses it, that profile must pass its QR tests before replacing it.
   Do not add an unreviewed heavy dependency or install it globally to hide skips.
2. **Prepare the server packages and account.** The server needs Python 3.12
   with venv support, nginx, coturn, cloudflared, systemd and a non-login
   `particle` service account. These are server provisioning operations; the
   deployment scripts do not install operating-system packages automatically.
   Keep the existing Pi installation available as a rollback host. From a
   separately authenticated checkout at the approved revision, preinstall the
   release controls outside every candidate bundle:

   ```bash
   sudo install -d -o root -g root -m 0755 /usr/local/lib/particle-masterserver
   sudo install -o root -g root -m 0755 deployment/realm-network-v3/storage_guard.py /usr/local/lib/particle-masterserver/storage_guard.py
   sudo install -o root -g root -m 0755 deployment/realm-network-v3/release_admission.py /usr/local/lib/particle-masterserver/release_admission.py
   sudo install -d -o root -g particle -m 2750 /var/cache/particle-release-admission
   ```

   Do not install or refresh these controls from a release handoff. Their fixed,
   root-owned copies authenticate the candidate before any candidate file is
   extracted or executed.
3. **Prepare owned directories.** `/opt/particle-masterserver` is the live
   runtime; `/opt/particle-masterserver-stage` is the single reusable stage.
   Stage, live runtime and `/var/backups/particle-masterserver` must be on one
   filesystem. The backup root is root:particle mode 0750; secret files remain
   0600. The service's state, cache and log directories belong to `particle`.
   `/etc/particle-masterserver` is root:particle 0750; each key is readable only
   by its intended service. The supervisor needs directory metadata access,
   not permission to read backup secret contents.
4. **Preserve identity.** Transfer the existing approved node signing key and
   verify its public pin against the clients. Keep settlement's service key
   separate from the node key. Transfer configuration through the existing
   protected administration channel; never place secrets in the source archive
   or command arguments. Do not start a second writable ledger authority.
5. **Admit storage before downloads or staging.** Register every local and
   remote generated root under the canonical project coordinator. Install the
   prepared `config/storage-policy.json.example` as
   `/etc/particle-masterserver/storage-policy.json`, root:particle 0640, after
   confirming the host allocation fits the canonical shared allowance. The
   example caps this workload at 5,000,000,000 bytes and preserves 20 GB free.
   The runtime, stage, state, TURN state, backup, cache, log and configuration
   roots are measured. The persistent journal namespace's machine-specific
   directory is also measured. Untrusted archives belong beneath
   `/var/cache/particle-masterserver`; authenticated extraction is confined to
   the separately registered, root-owned `/var/cache/particle-release-admission`.
   The service group receives read/traverse access for storage measurement but
   no permission to change authenticated bytes.
   No extraction or unregistered system-temp staging is allowed before the
   preinstalled control verifies the independently supplied archive digest.
   Host reservations are not cross-host quota enforcement: the canonical
   coordinator must admit the combined allocation before remote growth.
6. **Configure public networking.** Discovery uses Cloudflare Tunnel to
   `127.0.0.1:8081`; nginx forwards to Uvicorn on `127.0.0.1:8080`. Never expose
   either loopback port. TURN and the node mTLS hostname are DNS-only records.
   Allow TURN TCP/UDP 3478, TURN/TLS TCP 443 and UDP 49152–49407. Node mTLS uses
   TCP 8443, with its approved peer policy and client certificates. Restrict SSH
   to the administration policy. These firewall/DNS changes are server actions.
   Follow the [discovery tunnel handoff](#discovery-tunnel-handoff) before moving the public hostname.
7. **Install the reference edge and logging configuration.** Use the nginx,
   cloudflared and coturn examples with the server's real DNS names and TLS
   certificates. Install the supplied nginx/coturn systemd drop-ins and the
   `journald@particle-masterserver.conf.d/storage.conf` namespace limits on the
   server. Validate nginx configuration and certificate renewal before opening
   traffic. Public `/metrics` and `/v2/node` remain denied. Cloudflare client IP
   headers are trusted only from the loopback tunnel listener. Apply all ten
   supplied Cloudflare rules; established WebSocket frame limits remain the
   application's responsibility. Currency commands and registry descriptors
   remain capped at 256 KiB. The exact wallet operation lookup route accepts
   528 KiB for the original signed request plus current Passport lineage;
   the exact registry report endpoint accepts 2 MiB quorum proofs with its
   separate request-rate limit. Request streaming and disabled proxy temp
   files/caching prevent nginx from accumulating unaccounted spool data.
8. **Select TURN explicitly.** `PARTICLE_TURN_PROVIDER=coturn` uses owned TURN
   credentials regardless of unused Cloudflare variables. `cloudflare` selects
   the managed provider; `direct` returns STUN-only configuration. `auto`
   preserves previous provider selection. `PARTICLE_TURN_DISABLED=true` retains
   its compatibility override. Owned secrets must be non-example values of at
   least 32 bytes. For rotation, install both old and next `static-auth-secret`
   lines in coturn and restart it before activating the next entry in the
   issuer's bounded secret ring. Keep the old server secret through the last
   issued credential's expiry plus clock skew. A controlled relay restart can
   interrupt allocations; do it within the announced maintenance window.
9. **Quiesce and verify durable state.** Freeze old-primary ledger writes,
   create and integrity-check a consistent SQLite backup, and transfer the
   authoritative state to the selected primary. Keep the candidate dark while
   verifying health, readiness, key pin, V1/V2/V3, state channels and settlement.
   A code rollback cannot restore an older ledger after new transactions or
   migrations. The guard refuses that operation and leaves the service stopped
   for forward repair or explicit reconciliation. The old Pi must remain
   inactive as a writer after the VPS becomes primary.
10. **Deploy on the server.** Set the raw archive path/version, the measured peak
    growth from the admitted manifest, and the archive SHA-256 received through
    an authenticated channel independent of the archive, adjacent checksum, and
    manifest. Use the preinstalled supervisor and admission control, never a
    candidate script path. The guard atomically reserves storage, permits
    one deployment producer beside one main runtime and one separately reserved
    quorum runtime, bounds logs and duration, and
    terminates only its owned process group if admission limits are exceeded.

An optional quorum process uses `--log-name quorum` and the same registered
roots, atomic reservation registry and five-GB host allocation. It has no
independent storage allowance. Reserve its measured peak in addition to the
main service; a single 2-vCPU/4-GB VPS is not evidence that four independent
validators or both workloads fit. Qualify the actual deployment before enabling
them together.

```bash
: "${PARTICLE_RELEASE_ARCHIVE:?Set the unextracted release archive under /var/cache/particle-masterserver}"
: "${PARTICLE_RELEASE_ARCHIVE_SHA256:?Set the independently approved archive SHA-256}"
: "${PARTICLE_RELEASE_VERSION:?Set the version from its verified manifest}"
: "${PARTICLE_PUBLIC_V3_WS_URL:?Set the approved public V3 URL}"
: "${PARTICLE_DEPLOY_PEAK_BYTES:?Set the admitted conservative additional peak bytes}"
TRUSTED_DEPLOY=/usr/local/lib/particle-masterserver
sudo /usr/bin/python3 -I -B "$TRUSTED_DEPLOY/storage_guard.py" \
  --policy /etc/particle-masterserver/storage-policy.json \
  --planned-bytes "$PARTICLE_DEPLOY_PEAK_BYTES" \
  --log-name deployment --max-seconds 1800 -- \
  /usr/bin/python3 -I -B "$TRUSTED_DEPLOY/release_admission.py" \
  --archive "$PARTICLE_RELEASE_ARCHIVE" \
  --archive-sha256 "$PARTICLE_RELEASE_ARCHIVE_SHA256" \
  --version "$PARTICLE_RELEASE_VERSION" --action cutover -- \
  --profile ubuntu2404-x86_64 --mode install \
  --public-v3-ws-url "$PARTICLE_PUBLIC_V3_WS_URL" \
  --advertise-v3 true --turn-mode coturn \
  --atlas-enabled false --atlas-mesh-enabled false
```

Use `--mode upgrade` only for an existing deployment. The Pi target remains
`--profile pi-aarch64`; its installed edge configuration is not rewritten by
these scripts. An existing Pi with escaping venv links or inaccessible backup
directories must pass a real storage inventory before adopting the supervisor.
The guard fails before changing that live deployment; do not bypass it by
dropping roots. Fresh virtual environments use copied executables.

After staging, the producer hands its reservation down to a 20 MB remaining
allowance before starting the independently guarded runtime. The runtime's
1.7 GB future-growth reservation and existing retained bytes must both fit.
If admission fails, choose an approved retention/capacity change instead of
weakening the guard. Successful cutover retains one owned rollback candidate
and the latest useful failure; unmarked historical backups are preserved and
continue counting toward the allowance.

The storage guard rechecks project growth and free space after the launcher
exits. Qualify a per-run process owner on native Ubuntu before relying on this
check for tree retirement. Exercise a descendant that closes its output streams,
starts its own session and writes after the launcher exits. Verify the reservation
stays active until all owned descendants have stopped and final usage is measured.
Include a timeout case and verify that unrelated processes survive cleanup.

Verify real TURN allocation over UDP and TLS from two separate networks, SSE
delivery/reconnect, public metrics/node rejection, health/readiness, and the
absence of a second writable primary before changing public routing. Provider
backups are supplementary; test restoration of the actual ledger and signing
identity. Record the retained byte count and remaining allocation printed by
the supervisor. No successful production deployment is implied by local tests.

For rollback, use the same wrapper with `--log-name rollback`, a measured
positive peak reservation and bounded duration, invoking `scripts/rollback.sh
--backup-id` with the recorded ID. Missing or changed ledger evidence refuses
automatic rollback; it never rewinds transactions to make old code start.

Every lease-issuing process starts with a 150-second quiet period. Liveness
continues to respond, while `/readyz` returns 503 with
`relay-authority-startup-quarantine` and a bounded `Retry-After`. Cutover and
rollback allow at most 210 seconds for readiness; each loopback request has
a two-second absolute deadline and bounded headers. This expected warmup
does not trigger an early rollback.

Local validation wrappers retain at most 64 KiB of subprocess output in memory
and stop their owned process trees after 2 MB of output or their wall deadline.
They do not write temporary server logs. The exact `tools/testing_platform/
execution.py` and `tools/tooling/provenance.py` sources are bundled for this
validation tooling, together with their package initializers so imports remain
bound to the archive; the deployed service does not import them. Shared storage
admission remains mandatory for tests, browser profiles and generated evidence.
Run validation commands from the full source or release bundle, where `tools/`
sits beside `Masterserver/`, rather than from the installed service directory.

## Discovery tunnel handoff

R8 moved hosted discovery to the VPS. See the [changelog](../../CHANGELOG.md) for the verified result. The procedure below applies to a future handoff.

1. In the owning Cloudflare account, record the current route for
   `discovery.particlerealms.online`, its tunnel ID, active connectors and
   management mode. Keep the previous route for rollback. A public health
   response alone cannot identify the VPS as the serving origin.
2. Prepare a separate named VPS tunnel with no production DNS route. Starting a
   second connector on the existing live tunnel can immediately send player
   traffic to the candidate. Use the tunnel's own credential on the VPS.
   [Cloudflare replica behavior](https://developers.cloudflare.com/tunnel/configuration/)
3. For locally managed ingress, fill in the [tunnel template](../../cloudflared/config.yml.example)
   and run `cloudflared tunnel --config /etc/cloudflared/config.yml ingress validate`.
   Check rule selection with `cloudflared tunnel --config /etc/cloudflared/config.yml ingress rule URL`,
   substituting each full URL before making any DNS change. For a remotely
   managed tunnel, check the equivalent rules in the owning account. The
   discovery hostname must send `/v3/ws` to `http://127.0.0.1:8081` and
   return 404 for `/metrics`, `/v2/node` and its descendants. An unmatched hostname must return
   404. Set the discovery server name in the [nginx template](../../nginx/particle-masterserver.conf.example)
   and verify nginx forwards WebSocket upgrades to the master on port 8080.
4. Once the release is qualified, the old writer is quiesced and the operator
   approves cutover, move the discovery hostname to the VPS tunnel. From outside
   the VPS, verify TLS, readiness, both 404 responses and signed V1/V2/V3
   reconnects. Verify the published route points to the dedicated VPS tunnel
   ID and that its only active connector is the VPS connector mapped to local
   nginx. Use the two-client commands in
   [external edge acceptance](RUNBOOK.md#7-external-edge-and-pi-resource-acceptance).
   If acceptance fails, coordinate route rollback with the ledger recovery
   procedure in step 9 before enabling writes on the previous host.
