<!--
SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>

SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
-->

# Realm Network V3 deployment handoff

The current source adds the Ubuntu 24.04 x86_64/Python 3.12 target alongside
the Pi profile. Follow [VPS_SETUP.md](VPS_SETUP.md) for a new VPS, the bounded
storage supervisor, explicit TURN provider selection and ledger-safe rollback.
The ledger rollback guard covers the local service-ledger mode. It rejects
`PARTICLE_QUORUM_CONFIG_FILE` (the stateless HTTP gateway) and
`PARTICLE_QUORUM_NODE_CONFIG_FILE` (the validator): those upgrades need a separate
coordinated procedure that establishes validator and Comet state compatibility.
A gateway configuration does not identify a local ledger or prove that an
independent validator can safely run an older release.
These source changes require a fresh passing receipt and archive; an older
release cannot establish their validation. No server provisioning is performed
on the development PC or WSL.

This directory prepares the Phase 9 handoff locally. It never connects to,
updates, restarts, or otherwise modifies the Raspberry Pi. The server owner is
the only person who invokes the preinstalled release admission control on that
machine. Candidate `scripts/preflight.sh` and `scripts/cutover.sh` are reached
only after that root-owned control authenticates and extracts the archive;
`scripts/post_deploy_smoke.py` and `scripts/rollback.sh` remain owner-operated.

The archive is intentionally stateless. It contains no Realm state, identity,
Capsule, Chronicle, branch, organization, database, private key, TURN secret,
metrics token, mesh key, Cloudflare credential, or evidence-witness key.
Persistent signing material stays under `/etc/particle-masterserver/`.
Release `2026.10.24-r9` enables V3 and authenticated State Channel SSE as the
standard endpoints and selects managed
Cloudflare TURN for zero-setup browser reachability. Over r7 it adds State
Channel message version 2, which current clients send; `POST /v3/turn`, which
gives a V3 grant the ICE configuration `/v2/turn` gives a V2 grant, under the
same per-address budget; and the opt-in settlement ledger, which runs in the
Masterserver process once its configuration is named (RUNBOOK section 9). The backend-only TURN key
pair remains outside the archive and is entered by the server owner through the
existing hidden-prompt installer. Direct/STUN-only and legacy relay remain
explicit rollback/diagnostic modes.

## Artifact checklist

- [x] Immutable versioned source archive builder.
- [x] Archive SHA-256 checksum and JSON manifest.
- [x] Preinstalled root-owned admission control that snapshots the archive,
  verifies an independently delivered SHA-256, and safely extracts it before
  any candidate code runs.
- [x] Internal per-file SHA-256 inventory and extracted-bundle verifier.
- [x] Frozen aarch64 CPython 3.12 and 3.13 dependency-lock policy.
- [x] Secret-free V3 environment and Cloudflare rule deltas.
- [x] Hidden-prompt, exact-format, timestamped-backup, atomic Cloudflare TURN
  credential installer with no credential arguments or output.
- [x] Existing hardened systemd unit retained and reinstalled.
- [x] Source-bound full-suite plus local 128-client test receipt generator.
- [x] Mandatory 15-check Chromium direct-mode gate (V2 and V3), 11-check R7 endpoint gate,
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
- [x] Opt-in settlement ledger in the same process: systemd state directory as
  the one writable path, external config and P-256 service key checked by
  preflight, edge rules, and an archive guard against ledgers and their keys.
- [ ] Physical Pi preflight and cutover. User-operated only in the maintenance
  window after dual-stack clients trust the frozen V3 signing root.
- [ ] Post-cutover external acceptance and 128-client one-hour Pi gate.
  User-operated after the cutover.

## Local release commands

Create a passing receipt for the exact source tree, then build the archive:

```powershell
$version = "2026.10.24-r9"
$output = "C:\realm-network-v3-release-r9"
python Masterserver/deployment/realm-network-v3/record_local_tests.py --output "$output\realm-network-v3-$version-test-receipt.json"
python Masterserver/deployment/realm-network-v3/build_release.py --version $version --test-receipt "$output\realm-network-v3-$version-test-receipt.json" --output-dir $output
```

The receipt command refuses to pass if the source changes while tests run. The
builder refuses stale/failed receipts and existing output files. See
`RUNBOOK.md` for the user-operated Pi sequence.

## Exact locked Ubuntu runtime tests

The qualification controller and its storage coordinator run in the parent project. A standalone server install uses the published lockfile and installer.

`linux_lock_job.py --test-owned` is a separate, opt-in phase after successful
runtime lock generation. It requires the matching successful owner, receipt,
cleanup/accounting record, installed distribution manifest and published lock.
Both lock generation/retry and this phase accept `--wait-lock-seconds` from 0 to
3,600 (default 0). The shared helper announces contention once and waits with
bounded one-second intervals. Namespace registration and coordinator acquisition
share the same deadline. Path permission failures and storage admission failures
remain immediate errors; waiting never bypasses the lock or starts job outputs.
Before admission, a separate acquisition of the canonical producer lock registers
only `test-phase/pytest-tmp` as an explicitly owned fixture-link namespace. This
creates just an empty directory and tiny ownership marker, verifies prior cleanup,
and preserves all policy limits. It releases that lock before entering a fresh
project coordinator, whose policy signature includes the registration. Tiny setup
is reusable after refused admission; it never represents an admitted workload.
The phase then acquires the same coordinator and fresh 1 GiB storage admission.
One native Windows monitor enforces the owned-root byte ceiling, job deadline
and 20 GB free-space reserve, alongside the coordinator's complete project
measurements. Linux does not duplicate that scan through DrvFS. Before creating
job data and throughout each child run, it requires a one-use quota response to
its own random challenge. Responses require a complete native measurement no
older than five seconds and a successful coordinator check within two seconds.
Each challenge expires after five seconds on the Linux monotonic clock; queued
responses cannot revive an expired permission to run. Lost parent/control,
invalid responses or expiry permanently stop the worker's owned process groups.
The 120-second child limit remains; tests have a 1,200-second overall limit and
runtime preparation has a 900-second overall limit.

Linux produces a `ready` candidate receipt and proves its process groups have
exited. Only the Windows parent may publish the runtime lock: it stages the
bounded lock and reserves fixed-size evidence before final owned-root and
project-wide measurements. After approval, with the canonical lock still held,
it rechecks the sources and candidate, renames the already measured staging file
without replacing an existing file, and changes the fixed-size receipt to
`passed`. No growing writes occur after that approval. Publication failure
retains the candidate and records failure while preserving affirmative Linux
cleanup. `ready` receipts cannot qualify a runtime. Old failed receipts remain
eligible for explicit, freshly admitted retry; successful receipts using the new
quota protocol additionally require parent approval. Control challenge traffic
is bounded in count and size and is not retained as repeated log lines.

The original hash-installed runtime now records a bounded fingerprint of every
target file, including its executable, configuration and unrecorded import-path
files. Its fingerprint implementation is pinned separately from the unchanged
six-source retry namespace, and the completed receipt binds the exact runtime
manifest bytes. Test and TURN phases must match this original fingerprint before
work and preserve it afterward. Matching package versions alone is insufficient.
The trusted system-Python worker performs the first file comparison before it
starts the target interpreter, so altered executable or `.pth` startup code is
rejected before execution. Later target-side metadata and file checks remain.
Legacy successful records without the original byte evidence remain preserved
but cannot qualify exact runtime reuse; old failed records still support explicit
admitted retry.

Outputs stay in `Masterserver/work/linux-lock/test-phase`. The runtime's six
source hashes and evidence format remain unchanged; the new phase separately
binds its additional helper, development requirements and runtime-lock hashes.
It resolves a hashed development lock constrained by the runtime lock and rejects
any installation plan that replaces an existing distribution. New test wheels
are hash-verified into `test-tools`, appended after the original runtime's import
paths. Complete target-file fingerprints, interpreter identity, distribution
versions and source digests must agree before and after the tests.

Pytest first collects the complete suite, then runs deterministic module shards.
Every shard must cover its collected nodes. Only recorded Windows-only tests
and the three pre-existing optional OpenCV QR tests may skip. Missing required
dependencies, unexpected skips and incomplete shards fail the phase. Optional QR
skips explicitly report QR as unqualified; this does not establish parity with
an old server's optional features or qualify the financial-only quorum profile.

Successful shard fixtures are explicitly disposable: after a verified bounded
receipt, the helper validates the exact owned path and completely scans it before
removing only that shard's temp directory. Only the registered pytest namespace
accepts link objects: their existing ordinary targets must remain inside that
exact namespace, chains/cycles and missing/outside/special targets are rejected,
and each link is charged at least 16 KiB without traversing it. Windows LX targets
use the approved storage preflight decoder. Cleanup unlinks objects without
following targets. The scanner remains strict everywhere else. Failed shard
fixtures and concise evidence remain. Existing test output causes refusal before
admission. There is no automatic test retry/deletion; review its cleanup,
retention and verified overlay assets before any separately authorized retry.
The verified runtime and original evidence are never reset by this phase.

Deployment filesystem tests and pytest's own numbered-temp-directory aliases
retain their real links inside this narrowly accounted namespace. Parent/scanner
review and actual admitted Linux qualification are required before treating the
phase as a release gate. Unit tests do not establish native real-link deployment
qualification or real four-validator qualification for optional quorum mode.
