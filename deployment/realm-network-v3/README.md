<!--
SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>

SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
-->

# Realm Network V3 one-shot Pi handoff

This directory prepares the Phase 9 handoff locally. It never connects to,
updates, restarts, or otherwise modifies the Raspberry Pi. The server owner is
the only person who runs `scripts/preflight.sh`, `scripts/cutover.sh`,
`scripts/post_deploy_smoke.py`, or `scripts/rollback.sh` on that machine.

The archive is intentionally stateless. It contains no Realm state, identity,
Capsule, Chronicle, branch, organization, database, private key, TURN secret,
metrics token, mesh key, Cloudflare credential, or evidence-witness key.
Persistent signing material stays under `/etc/particle-masterserver/`.
Release `2026.08.02-r7` enables V3 and authenticated State Channel SSE as the
standard endpoints and selects managed
Cloudflare TURN for zero-setup browser reachability. The backend-only TURN key
pair remains outside the archive and is entered by the server owner through the
existing hidden-prompt installer. Direct/STUN-only and legacy relay remain
explicit rollback/diagnostic modes.

## Artifact checklist

- [x] Immutable versioned source archive builder.
- [x] Archive SHA-256 checksum and JSON manifest.
- [x] Internal per-file SHA-256 inventory and extracted-bundle verifier.
- [x] Frozen aarch64 CPython 3.12 and 3.13 dependency-lock policy.
- [x] Secret-free V3 environment and Cloudflare rule deltas.
- [x] Hidden-prompt, exact-format, timestamped-backup, atomic Cloudflare TURN
  credential installer with no credential arguments or output.
- [x] Existing hardened systemd unit retained and reinstalled.
- [x] Source-bound full-suite plus local 128-client test receipt generator.
- [x] Mandatory 13-check Chromium direct-mode gate, 8-check R7 endpoint gate,
  and `/2` receipt/manifest
  schemas bound to the exact daemon, collaboration, browser-page, and runner
  source hashes without packaging the browser OS.
- [x] Non-mutating Pi OS, architecture, Python, disk, RAM, swap, key, port,
  service, selected connectivity mode, health, and V1/V2 preflight.
- [x] Staged dependency install, timestamped backup, same-filesystem atomic
  directory swap, restart, and automatic rollback on failure.
- [x] V1/V2/V3, pin, fail-closed, authenticated direct/STUN-only response,
  State Channel SSE, Atlas, metrics, reconnect, and two-client post-cutover
  smoke.
- [x] Explicit rollback that restores the timestamped backup byte-faithfully,
  changes only V3 exposure flags to false, preserves the exact prior TURN and
  readiness selection, and retains the failed/forward tree.
- [x] Exact operator sequence, expected output, and recovery instructions.
- [ ] Physical Pi preflight and cutover. User-operated only in the maintenance
  window after dual-stack clients trust the frozen V3 signing root.
- [ ] Post-cutover external acceptance and 128-client one-hour Pi gate.
  User-operated after the cutover.

## Local release commands

Create a passing receipt for the exact source tree, then build the archive:

```powershell
$version = "2026.08.02-r7"
$output = "C:\realm-network-v3-release-r7"
python Masterserver/deployment/realm-network-v3/record_local_tests.py --output "$output\realm-network-v3-$version-test-receipt.json"
python Masterserver/deployment/realm-network-v3/build_release.py --version $version --test-receipt "$output\realm-network-v3-$version-test-receipt.json" --output-dir $output
```

The receipt command refuses to pass if the source changes while tests run. The
builder refuses stale/failed receipts and existing output files. See
`RUNBOOK.md` for the user-operated Pi sequence.
