# Owned TURN qualification, revision 1

Status: the harness and pure control/configuration tests are source-complete.
No coturn binary, listener, certificate fixture or integration run is claimed by
those tests. Local qualification and public VPS qualification are separate gates.

## Prerequisites and admission

Use a dedicated non-root Linux test user and already prepared, externally
verified `turnserver`, `turnutils_uclient` and `turnutils_peer` binaries. The
harness neither installs nor downloads them. Verify package provenance/integrity
using the host's trusted package system, record its version, then supply the
absolute resolved executable paths and their verified SHA-256 values. Do not
accept a downloaded executable merely because its self-computed hash matches an
untrusted adjacent checksum. Distribution package verification must precede the
hash supplied to this harness.

Register the canonical project, its Linux workspace alias and the exact output
root with the existing storage policy. Reuse the project's **existing** producer
lock; a fresh per-test lock is not shared coordination. The root's parent, lock
file and approved storage-preflight script must already exist. Root/lock/tool
paths must be absolute, resolved, and contain no whitespace. The lock must be
accessible to the dedicated test user. This is an explicit local-only run; never
copy its generated configuration into production.

The standalone command below is for a native Linux project whose canonical
producer coordinator uses that same `flock`. It explicitly refuses WSL: a Linux
`flock` and local preflight cannot replace the Windows project's `msvcrt` lease.
The internal Windows-parent integration is described below; it has no public
skip-admission option and does not treat environment variables as authorization.

Set these environment variables to the verified existing paths/digests and the
registered project/root. Then execute this exact argument form from the project:

```sh
: "${PROJECT:?canonical registered project path}"
: "${TURN_RUN_ROOT:?registered caller-owned output root}"
: "${PROJECT_PRODUCER_LOCK:?existing shared producer lock}"
: "${STORAGE_PREFLIGHT:?approved storage_preflight.py path}"
: "${TURN_SERVER:?verified absolute turnserver path}"
: "${TURN_CLIENT:?verified absolute turnutils_uclient path}"
: "${TURN_PEER:?verified absolute turnutils_peer path}"
: "${TURN_SERVER_SHA256:?externally verified binary digest}"
: "${TURN_CLIENT_SHA256:?externally verified binary digest}"
: "${TURN_PEER_SHA256:?externally verified binary digest}"
python3 -B "$PROJECT/Masterserver/deployment/realm-network-v3/scripts/qualify_coturn.py" \
  --project "$PROJECT" --run-root "$TURN_RUN_ROOT" \
  --producer-lock "$PROJECT_PRODUCER_LOCK" --storage-preflight "$STORAGE_PREFLIGHT" \
  --turnserver "$TURN_SERVER" --turnserver-sha256 "$TURN_SERVER_SHA256" \
  --uclient "$TURN_CLIENT" --uclient-sha256 "$TURN_CLIENT_SHA256" \
  --peer "$TURN_PEER" --peer-sha256 "$TURN_PEER_SHA256" \
  --test-only-loopback-exception
```

The harness acquires that lock and runs the approved preflight for 4,194,304
planned additional bytes and the exact run root. It refuses a nonzero admission
result. It does not rewrite the storage policy, reset its baseline, or admit
another producer concurrently. The Linux preflight installation must implement
the same project-wide budget and free-space policy; the harness has no bypass.

### Internal Windows-parent TURN phase

`run_admitted(args, context)` is an internal Python entry, not a standalone CLI.
The existing Windows parent must first acquire its canonical ProjectCoordinator,
admit all preparation/runtime/output roots and conservative peak growth, bind
source/package evidence, and explicitly authorize `coturn-qualification` in its
Linux gate. A `server-tests` or lock-generation gate does not authorize TURN.
The existing heartbeat, aggregate Supervisor, guarded phase launcher, final
process-group check and CLEAN acknowledgement remain mandatory. The parent
exposes `--turn-owned`; source integration does not claim an admitted TURN run
has passed.

The parent constructs `AdmittedTurnContext(root, project, process_group, deadline,
admission_check)` inside its guarded phase child. The bound paths/deadline/group
are immutable. `admission_check(phase)` must return exactly `True` only after
validating the actual authorized phase, gate/token/owner agreement, frozen
source and binary evidence, worker ancestry, current parent heartbeat and live
supervisor. It is rechecked before core execution, before every child launch,
and throughout monitoring; it is not a caller-supplied boolean bypass.

The qualifier requires the same canonical project, a strict descendant run root
within the admitted root, all three verified binaries inside that admitted root,
and the current outer phase PGID. The qualification core keeps its own 4 MiB
run-root, log, allocation, pacing and 120-second limits; the parent's earlier
deadline also applies. Children inherit the outer group and arm Linux parent-death
SIGKILL before exec. Normal cleanup targets their individual PIDs; final parent
group cleanup must prove all descendants gone before CLEAN. Never invoke the
core directly, create another WSL lock, or run it in the parent worker itself.

From the complete Windows source/release bundle, the explicit parent entry is:

```powershell
python -B Masterserver/deployment/realm-network-v3/linux_lock_job.py --turn-owned --wait-lock-seconds 3600
```

This requires matching successful runtime, published lock, parent approval and
cleanup/accounting evidence from the existing Linux lock job. It creates only
`work/linux-lock/turn-phase` after fresh shared admission; an existing phase root
requires retention review and is never automatically replaced. Preparation and
traffic run in one tracked outer Linux group under the verified target Python.
Its guardian has an explicit maximum of 900 seconds; inner qualification children
retain their 120-second maximum. Loss of the worker's native Windows quota proof
kills that entire outer group. The child also checks its exact gate, source and
runtime evidence, guardian ancestry and bounded deadline. Before/after complete
target-runtime hashes must match; no pytest overlay or package replacement is
performed. Only the parent can promote the TURN receipt after CLEAN, process and
reader joins, and final native/aggregate accounting. TURN never publishes or
replaces a runtime lock.

### Isolated Ubuntu package preparation

Do not extract a whole distribution tree into an owned root: Debian packages
contain symlinks that the owned-root scanner correctly refuses. After separate
parent admission, verify the Ubuntu InRelease signature, Packages digest and
exact package size/SHA-256, then inspect each bounded archive without installing
it. Retain an explicit allowlist consisting of the three required executable ELF
files and only missing shared-library ELF payloads. Resolve package-internal
hard-link/symlink aliases against verified archive members, reject cycles,
absolute/external targets and special files, and materialize each needed filename
as a regular file. Never create links in the owned tree or run maintainer scripts.
Executable aliases must keep the names the utility dispatch expects. Verify ELF
dependencies against the prepared library directory and existing installed
libraries, retain package-to-member hashes, and set the phase's library path only
to the prepared directory followed by the recorded Ubuntu system library directory.
Dispose only that job's verified disposable archives
after preparation; neither package installation nor a new launcher is needed.

`coturn_phase.run_admitted_phase(context, run, check)` implements that preparation
and calls the existing admitted qualifier through `turn_owned.run_child`.
Importing either module or passing a lock-generation gate cannot run qualification.
The parent reserves 64 MiB for `coturn-prep` and 4 MiB for
`coturn-traffic` inside its one registered root, and binds this module, the
qualifier, guardian, HTTP helper and exact seven-package plan into source evidence.
There is no standalone preparation command or automatic retry of existing roots.
The admission estimate also includes the existing 2,000,000-byte combined job log
and 2 MiB publication/accounting headroom, totaling 75,400,320 additional bytes.
The native supervisor continues to count the full retained Linux root, including
the original verified runtime and other retained phases. Before creating phase
outputs, the parent measures that root completely under the producer lease. The
TURN witness ceiling is the smaller of the existing root ceiling and that native
baseline plus exactly 75,400,320 bytes. Both the Windows supervisor/reply path and
Linux witness enforce that bound; TURN cannot use the larger generic runtime-job
ceiling as an allowance for unadmitted growth.

The module re-verifies cached Ubuntu InRelease signatures with the installed
Ubuntu archive keyring. Updates/security require a Date no older than seven days;
future dates and expired Valid-Until are rejected. The immutable Noble release
base has no age limit when Valid-Until is absent. Stale rolling metadata triggers
a bounded current InRelease download. A missing matching plain Packages cache
uses one authenticated compressed index of at most 32 MiB, decompressed as a
stream without an expanded index file. The reviewed packages total 1,903,282
archive bytes and declare 9,295,872 installed bytes. Only selected ELF files are
written; at most one archive is retained during extraction. The 64 MiB reservation
includes signature metadata, compressed index staging, ELF files and one concise
receipt. Any package pin removed from current authenticated metadata fails closed
and requires review, rather than silently selecting another version.

The receipt binds archive hashes, selected member hashes and the reused host ELF
dependency closure; that closure is checked again after traffic. No production
patch currency, public TLS443, browser fallback, restrictive network or VPS
capacity qualification follows from these source tests. Actual package extraction,
loader compatibility and local traffic still require the admitted Linux phase.
This narrow host profile refuses loader environment overrides, system preloads
and a `glibc-hwcaps` directory, because those can select libraries outside the
recorded direct system-library lookup. Supporting them needs explicit loader
resolution evidence instead of silently widening the accepted runtime.

## What the local test does

It binds UDP/TCP to `127.0.0.1:53580`, TLS to `127.0.0.1:53581`, the echo peer to
`127.0.0.1:53582`, and relay allocations to ports 53600–53615. These unprivileged
ports can be changed explicitly while retaining non-overlap and a maximum
16-port relay range. No production unit, firewall, listener or config is changed.

The generated config preserves the production private-address denials and adds
one explicit `127.0.0.1` echo-peer exception. Other loopback addresses remain
denied. Coturn's allowed-address precedence is intentional here and is confined
to this loopback-bound test. Production must retain its existing private-peer
restrictions and must not enable `allow-loopback-peers`.

The actual application `LegacyTurnProvider` generates ephemeral REST credentials.
The test requires a fresh authenticated allocation, a permitted echo-peer
permission, authenticated 403 responses for three blocked private peers, and 401 for
an allocation using expired credentials. The expiry assertion covers **new
allocations**, not forced termination of an allocation already established.
The control probe checks transaction/method binding and success/error integrity;
only 401 authentication challenges and 438 stale-nonce errors may omit integrity.
Attributes after MESSAGE-INTEGRITY cannot inject a permission-denial result.
Its wire fields follow [STUN RFC 8489](https://www.rfc-editor.org/rfc/rfc8489.html)
and [TURN RFC 8656](https://www.rfc-editor.org/rfc/rfc8656.html).

Each positive path then sends and receives real payloads through coturn and the
owned echo process: UDP client, TCP client, and TLS client. TCP/TLS carry UDP relay
allocations, matching production `no-tcp-relay`; the test does not request RFC6062
TCP relay endpoints. TLS uses an ephemeral CA fixture and a separate hostname-
verified TLS handshake. A zero exit code alone does not pass: final sent/received
packet totals must exist, match, and include the configured message count.
See coturn's [utility options](https://github.com/coturn/coturn/blob/master/README.turnutils)
and [final statistics implementation](https://github.com/coturn/coturn/blob/master/src/apps/uclient/uclient.c).

The same coturn process also proves secret-rotation overlap. Its test config
contains two freshly generated ephemeral static secrets. The real provider first
issues an `old` credential while `new` is scheduled for the future, then makes
`new` active and issues its credential at the actual wall clock. Both credentials
remain valid for the bounded run. The UDP relay flow uses the old credential
after the switch; TCP and TLS relay flows use the new credential. This reuses the
three measured flows, without adding allocations or changing the traffic budget.
The receipt must include `secret-rotation-old-overlap` and
`secret-rotation-new-active`, bound to their distinct key IDs, the active `new`
key, the unchanged server process and the corresponding UDP/TLS packet totals.
Either omitted or inconsistent rotation record prevents parent qualification.
Both secrets and all old, new and expired usernames/passwords are redacted from
failure summaries and retained logs; credential values are never receipt fields.

The default is 12 packets of 256 bytes, paced at 20 ms, with one test client.
Server limits are two allocations per credential, eight total, 65,536 bytes/s per
allocation and 262,144 bytes/s aggregate in each direction. The test deadline is
120 seconds, with 30 seconds per client stage. Each external process runs in an
owned process group under an independent Linux guardian, including parent-death
cleanup. Only those groups are terminated; there is no name-based `pkill`.
These limits use coturn's [documented quota and bandwidth controls](https://github.com/coturn/coturn/blob/master/examples/etc/turnserver.conf).

The producer caps individual generated files at 256 KiB, the root at 4 MiB, total
subprocess output at 2 MiB, and retained failure output at 64 KiB. It removes only
its exact disposable config, key, certificate, PID and SQLite files after stopping
owned processes. It overwrites `latest-success.json`, `latest-failure.json` and
`latest-failure.log`, retaining at most one of each. Credentials are redacted from
failure output. A prior crash's unfinished files cause refusal; verify that old
producer's state before doing any separately authorized cleanup.

Pass requires all five named checks. JSON always says `tls443Qualified: false`
and `restrictiveNetworkQualified: false`: high-port loopback success proves neither.

## Public VPS and restrictive-network gate

After separately admitting deployment/testing, reserve the public IP's TCP 443
listener for coturn or give TURN its own IP. Two independent services cannot both
bind the same address/port. An ordinary HTTP reverse proxy is not a TURN relay.
Use the real TURN hostname, a publicly trusted certificate, the real address/NAT
mapping, the production private-peer denials, and the allowed UDP relay range.
Confirm these against the installed service and firewall, not the example file.

Run from a separate authorized host using a separate **public** echo peer. Obtain
short-lived credentials through the normal admitted V3 TURN endpoint. Keep them
out of saved shell history and general logs. On that admitted test host, with the
verified binary paths and CA bundle already assigned, these are the client forms:

```sh
"$TURN_CLIENT" -c -X -m 1 -n 12 -l 256 -z 20 \
  -e "$PEER_PUBLIC_IPV4" -r "$PEER_PORT" -p 3478 \
  -u "$TURN_USERNAME" -w "$TURN_CREDENTIAL" "$TURN_PUBLIC_IPV4"
"$TURN_CLIENT" -t -c -X -m 1 -n 12 -l 256 -z 20 \
  -e "$PEER_PUBLIC_IPV4" -r "$PEER_PORT" -p 3478 \
  -u "$TURN_USERNAME" -w "$TURN_CREDENTIAL" "$TURN_PUBLIC_IPV4"
"$TURN_CLIENT" -t -S -E "$PUBLIC_CA_BUNDLE" -c -X -m 1 -n 12 -l 256 -z 20 \
  -e "$PEER_PUBLIC_IPV4" -r "$PEER_PORT" -p 443 \
  -u "$TURN_USERNAME" -w "$TURN_CREDENTIAL" "$TURN_PUBLIC_IPV4"
```

These forms must run under the same admitted job's 30-second process deadline and
64-KiB output cap, with its owned public peer supervised as well; they are not
permission to launch unbounded standalone jobs. The local script intentionally
does not accept a remote address or weaken the live relay. Verify public hostname
and chain separately, because utility CA verification does not by itself establish
all browser hostname checks. Finally verify actual browser WebRTC selected relay
candidate pairs on a genuinely restrictive external network. Record UDP blocking
or network policy evidence and TLS/443 relay success. Do not infer this from a
local TCP connection or an unrestricted connection to the VPS.

## Mixed master workload calibration

Measure the 2-vCPU/4-GB VPS under one admitted, bounded job with an idle baseline,
then 45-second mixed stages. Start with 16 proven V3 sessions at 0.5 signed
rendezvous messages/s each, four SSE channels publishing a 16-KiB snapshot once/s,
and two TURN allocations paced to 64 kbit/s of application payload each. Increase
one dimension per stage, for example V3 session/message rate, SSE byte rate, then
TURN allocations/rate. Use actual message sizes and packet counts in the receipt.
These are workload inputs, not a supported player count.

The existing master generator accepts explicit `--clients`, `--duration`, and
`--signal-rate`; use `--protocol v3`, the pinned server key, and the intended test
route in `tests/network/mesh_test.py`. Its smoke label alone is not a capacity
qualification. SSE traffic must exercise snapshot/patch/reconnect behavior rather
than only opening idle sockets. Coordinate all producers under the same shared
job reservation and owned process supervisor; do not run independent growing jobs.

Record master request/replay errors, event-loop lag, process CPU/RSS/FDs, coturn
CPU/RSS, allocation errors, payload loss, host memory, and public ingress/egress.
Master metrics include `event_loop_lag_seconds`, `process_cpu_percent_one_core`,
`process_cpu_percent`, and `process_rss_bytes`. TURN echo traffic crosses both relay
legs: derive offered wire load from measured bytes, including return traffic and
TLS/UDP overhead, rather than treating application payload as NIC bandwidth.

Before each larger stage compare against the idle baseline and the product's
latency requirement. Stop on unexplained loss, authorization/storage errors,
sustained queue growth, or resource ceilings. Retain at least 20% host memory and
CPU headroom as a provisional deployment safety margin. Establish the production
allocation/bandwidth values from the last repeatably passing mixed workload;
the advertised 500-Mbit/s link and a successful local test are not capacity proof.
