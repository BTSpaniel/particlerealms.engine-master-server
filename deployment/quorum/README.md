# CometBFT quorum deployment

The supported consensus binary is **CometBFT 0.38.26**. The Python process is an
ABCI application and HTTP proof gateway, not an alternative consensus engine.
The source builder pins upstream release commit
[`94d77f9f51a72e2b7d832798859f6222f08028f8`](https://github.com/cometbft/cometbft/commit/94d77f9f51a72e2b7d832798859f6222f08028f8)
and refuses a retargeted `v0.38.26` tag before fetching source.
Install the verified binary and services only on the intended servers. Do not
replace an existing service ledger with four writable copies of its SQLite file.
Moving the existing main service to the VPS preserves its service mode, original
ledger genesis, database history and signing authority. It is not a conversion to
quorum mode. Importing a service ledger into Comet is currently unsupported: the
executor refuses a nonempty database without its existing quorum checkpoint
before changing journal mode or applying migrations. Turning off workload flags
cannot bypass that check or strand outstanding compute, resource or bridge work.
Start a new quorum chain with an empty application database, or resume its intact,
verified quorum state; never delete the checkpoint to reinitialize ledger history.

Each approved validator has its own Comet home, validator key, ABCI database and
node configuration. All replicas share the exact original ledger manifest,
execution policy, genesis time, chain ID and approved validator public keys with
voting power. Never copy validator private keys between active nodes. Initial
height is 1 and vote extensions remain disabled. The executor refuses workload
profiles that have not been adapted to quorum semantics. The current profile
supports wallet reads and recovery, transfers, exchange, hash/time locked swaps,
identity updates, supply reports, and authorized per-network pricing updates.
Its finalized `resources.catalog` query provides ledger-bound asset metadata for
wallet display and exchange review; it does not enable resource or compute work.
It refuses configuration with `computeEnabled`, any bridge policy, issuance, or
PRS `resourcesEnabled`. Compute/hosting, resource challenges, backed-asset bridge
mint/release, and issuance are therefore service-mode features at present. A
quorum network must not advertise them or claim parity with that service profile.
Random challenges need a separate consensus-safe entropy contract; bridge proofs
and hosting authority leases also require versioned quorum finality verification.

All validators must run the same reviewed Python executor release and locked
dependencies as well as the pinned Comet binary. The configuration hash commits
execution settings; it is not a hash of the installed Python source. Coordinate
executor upgrades across the validator set and qualify replay before resuming
settlement. This profile does not implement automatic mixed-version upgrades.

`settlement.quorum_config.load_node_config` accepts the versioned
`particle-currency-quorum-node-v1` contract: `settlement`, `genesis`, `chainId`,
`genesisTimeMs`, `approvedValidators`, `abciPort`, `rpcUrl`, `cometHome`, and
`cometBinary`, and mandatory lowercase-hex `cometBinarySha256`. Verify the official
release archive checksums before extraction, then pin the approved executable's
SHA-256. The launcher streams and checks that hash before invoking even `version`;
reporting the right version alone is insufficient. Production launch is Linux-only:
the launcher rejects symlink components and group/world-writable binary paths,
copies the approved bytes into a sealed executable memory file, and uses that same
descriptor for both `version` and `start`. Root or the service account may own the
binary and its directories; the service account must be allowed to execute it.
`approvedValidators` contains `publicKeyBase64` and integer `power`.
The settlement section uses the existing explicit financial policy fields, with
an absolute database path. It contains no service signing key. The in-memory
compatibility key required by legacy construction never signs quorum records.
Optional `networkPolicies` approves additional network names and their initial
pricing policies on the same ledger. Optional `pricingControllers` explicitly
lists each network's controlling Passport IDs; the default empty list grants no
pricing authority. Both are committed in the immutable execution configuration.

Run `python -B -m settlement.quorum_node --config <approved-absolute-path>
--configuration-hash` before genesis creation. Put that exact value in Comet's
genesis `app_state.configurationHash`. All nodes must report the same value.
Genesis must contain the approved Ed25519 validators and their exact power.
Keep the initial genesis document as a unique durable input.

The gateway uses `particle-currency-quorum-gateway-v1` with `enabled`, `networkId`,
`ledgerId`, loopback `rpcUrl`, and `trust`. Trust explicitly contains `chainId`,
`genesisHash`, `trustedHeight`, `trustedHash`, `trustedAt`, and `trustingPeriodMs`.
The genesis hash is SHA-256 over canonical JSON of the actual bounded RPC
`genesis` object, including validators and consensus parameters. The trust hash
is the independently approved Comet header hash; `trustedAt` is its timestamp in
milliseconds. Never accept a checkpoint solely because an endpoint reports it.
Expired trust needs explicit operator repinning; a verified wallet may advance
and persist its existing trust through valid proofs.

Set `PARTICLE_QUORUM_CONFIG_FILE` for the master HTTP process. It is mutually
exclusive with a service-ledger configuration. Every authenticated wallet query
is finalized, including operation-outcome recovery. Public `/supply` returns an
explicit unavailable response; publication uses the finalized signed supply
query packet `{body,quorum:{request,response}}` and the network registry.

Production launch uses `run-node.sh` and the existing shared storage supervisor.
Set the three required environment variables in that script and use the intended
Python environment. Register the ABCI database, **Comet home including blockstore,
transaction index and consensus WAL**, logs, staging and backups in the shared
host policy before starting. A typical Comet home under
`/var/lib/particle-masterserver/quorum/node-a/comet` is covered by the existing
state root. External locations must be registered explicitly. This is one shared
5,000,000,000-byte project allowance, not a new allowance per validator. The
`quorum` runtime reservation coexists with the HTTP runtime reservation and both
are counted in full. Each log is bounded by the supervisor. Capacity exhaustion
stops its owned process group and preserves financial history; restore capacity
before restart. SQLite's budget does not cover Comet's independent files.

Expose HTTP through the existing TLS proxy. Keep Comet RPC and ABCI on loopback;
permit P2P only between approved network peers. Use one master HTTP worker per
process. Quorum responses and registry report submissions are bounded to 2 MiB;
ordinary signed requests and deterministic results remain bounded to 256 KiB.
Only `wallet.operation` may carry a 540,672-byte signed envelope, with its embedded
original and current authentication each still capped at 256 KiB. The finalized
block limit remains 1 MiB; proof packets remain bounded to 2 MiB.

Validation must include the real four-validator qualification harness before a
quorum network is enabled for users. Pure-memory executor, protobuf, finality and
loopback RPC tests are necessary but do not replace running the pinned binary.

The v0.38.26 release may have no prebuilt assets. `build_comet.py` builds that exact
Git tag without installing a system toolchain. The helper itself acquires the
existing shared project producer lock and runs the required storage preflight for
a conservative 4,000,000,000-byte additional peak. It accepts `--root`, canonical
`--project`, and the absolute `--coordinator` path for the existing approved
ProjectCoordinator module. The root must be under the registered Masterserver/work
directory. Do not call it while already holding the producer lock. There is no
environment-variable admission bypass. Optional `--commit` pins an independently
approved source commit and `--go-version` pins an exact Go release.
It selects a stable Go toolchain from official metadata, verifies its archive
checksum, and checks out the exact resolved Comet commit. Go compilation uses one
worker, readonly go.mod/go.sum, the public Go checksum database, isolated module
and build caches, and no automatic toolchain downloads. Go configuration and
telemetry are isolated under the admitted root and telemetry is disabled.
The local helper supports native Windows. It attaches the gated worker to the
existing Windows ProcessTree job before releasing it; all compiler descendants
remain owned, aggregate project usage is monitored, and cleanup is confirmed
before the coordinator releases its lock. WSL subprocesses are not supported by
this launcher. Production Linux runtime uses the separate storage guard above.
Subprocess output is drained into a bounded 64 KiB tail; outer worker output has
a 2 MB total ceiling and only the final 8,000 characters are printed. No full
compiler transcript is retained. Comet databases, WAL, module caches and temporary
files remain included in the owned byte ceiling and aggregate project accounting.

The retained build consists of one expanded verified toolchain, one shallow
source checkout, one module cache, one build cache/profile, the verified binary,
and at most one previous binary. Dependency archives inside Go's module cache are
retained because `go mod verify` uses them; they are included in the admission.
The newly downloaded Go archive is removed after the expanded tree is verified.
Build temporary roots are included in the runtime monitor and retained on failure
for inspection. A concise lock file is overwritten rather than appended. Reuse
the same compatible root for retries; changing chats does not create capacity.

`tests/quorum/four_validators.py` uses the same `--project`, `--coordinator`, and
gated admission lifecycle with the verified executable and `--binary-sha256`.
Run it after the build has exited and repeat complete admission. It creates four isolated validators,
checks 3/4 progress and 2/4 halt, submits two conflicting spends of the same inputs,
requires one finalized debit and one durable rejection, and retries both original
requests. It recovers a pending payment after restarting one stopped validator,
then restarts the other and checks all four application hashes. The final wallet
checks require exactly three receipt-linked transfer debits totaling 720 units,
with payer balance 280 and recipient balance 720. A failed supervisor, final
storage measurement or deadline prevents a successful result after cleanup.
These scenarios are implemented in source. The memory-only executor regression
checks their financial assertions and rejects altered balance, debit and history
evidence; it does not qualify real Comet networking or crash recovery. The native
four-validator run remains unexecuted until separately admitted. This harness
also does not establish network-partition or disk-corruption recovery behavior.
It stops only its owned processes at the byte/time limits. Its output root is marked disposable
before creation and retained as the latest qualification evidence. Never run the
build and qualification producers concurrently without shared atomic reservations.
