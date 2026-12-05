# Particle Masterserver V3 (with V2/V1 compatibility)

A standalone Particle-native discovery, admission, encrypted-signaling, TURN
credential, and trusted-node mesh service. It is a doorway, not gameplay
authority: rendezvous state is ephemeral, V2 routes are opaque, and signaling
payloads are HPKE ciphertext the service cannot inspect.

It can also run the Particle settlement ledger (`settlement/`) in the same
process. The ledger is opt-in and uses a SQLite
database in the state directory, serving `/api/currency/v1` (see
`deployment/realm-network-v3/RUNBOOK.md`, section 9).

Settlement V2 responses sign `ledgerId` and a required `requestDigest`, calculated
from the exact request body with domain `particle-currency.request` and schema
equal to that request's format. Clients verify the digest against their original
request before accepting either success or rejection. Request IDs alone do not
identify a Passport's operation. V1 wire fields remain unchanged; a wallet that
has adopted a verified ledger reconciles saved V1 payments through a fresh V2
`wallet.operation` query and retains not-found originals until a verified terminal
outcome, including verified expiry without a commit. It never silently replaces
or directly retries legacy payments. Historical stored
receipts are preserved, and retried V2 responses receive the required binding.
Ordinary signed envelopes and results are bounded to 256 KiB. Only
`wallet.operation` permits a 540,672-byte envelope, so one complete original
request and the current identity proof can coexist; each remains independently
bounded to 256 KiB. This allowance does not apply to another monetary command.

The optional `particle-bft-v1` backend runs our first-party consensus engine in
the master process, with no CometBFT executable. Its explicit consensus genesis
pins four equally weighted Ed25519 validators, the existing financial ledger
identity, execution configuration hash, and initial state hash. Three validators
must certify each block. Losing two validators pauses settlement. The original
financial genesis and receipts remain application data; changing endpoints does
not change their ledger identity. This backend retains the executor's
`financial-only-v1` feature profile, reported by the currency status endpoint.

Select it with `PARTICLE_QUORUM_CONFIG_FILE` using
`particle-currency-quorum-node-v2` (embedded validator) or
`particle-currency-quorum-gateway-v2` (gateway to approved replicas), with explicit
`protocol: "particle-bft-v1"`. The exact schemas are in
[`settlement/quorum_config.py`](settlement/quorum_config.py). Node configuration
requires the existing `settlement` settings, original `financialGenesis`, a
`trust` descriptor containing the complete consensus genesis, a private Ed25519
key file, and exactly three approved validator/URL pairs. Gateway configuration
requires `networkId`, `ledgerId`, one to four `endpoints`, and the same `trust`.
Both require explicit `enabled`. This does not generate validator keys, balances, prices,
membership, or a migration. A database previously committed by another backend
is refused; legacy Comet configurations and proofs retain their original path.

Wallet responses contain transaction inclusion and signed commit certificates
for heights H and H+1, where H+1 commits H's deterministic execution results.
The Python and browser verifiers share a conformance vector and reject unknown
engines, expired trust, changed ledger identity, and tampered results. The
versioned wire contract is in
[`settlement/particle_finality.py`](settlement/particle_finality.py). Signing state
and ledger commits are durable in one SQLite database. Missing or inconsistent
native journals refuse startup. Restoring an old complete database snapshot with
the same validator key is unsafe: local consistency checks cannot prove that key
never signed later votes. Independent-host and real disk-failure qualification
remain necessary before production validator admission.

`/v1/ws` and `particle-discovery/1` remain available for explicit legacy
compatibility. V2 pin, manifest, or integrity failure never triggers an
automatic downgrade.

## Authenticated TCP stream relay

Set `PARTICLE_STREAM_RELAY_CONFIG_FILE` to a protected policy file to enable
`/v3/streams`. See the [example policy](deployment/realm-network-v3/config/stream-relay.json.example).
The relay verifies Passport device grants and connects to explicitly allowed
host and port pairs. Its SQLite database persists device revocations and daily
byte usage. Both traffic directions reserve bytes against the Passport,
client-address and global limits before forwarding.

On 5 December 2026, two competing streams stopped at exactly 775 bytes for
each independently tested limit in VPS staging. A subsequent full reboot of
the live VPS preserved all six baseline counters across those three scopes.
Public discovery kept its signing identity, a revoked device was refused, and
its valid sibling completed a certificate-verified HTTPS request through the relay.

## Hosted discovery

The public discovery service runs on Ubuntu 24.04 LTS. The R8 move from the
Raspberry Pi preserved the signing identity that clients already trust.
Use [status](https://discovery.particlerealms.online/status) for the service
version and [readiness](https://discovery.particlerealms.online/readyz) for a
probe that returns HTTP 204 when ready. Cloudflare Tunnel carries discovery
traffic to the service. Cloudflare Realtime TURN relays peer traffic when
clients need it.

The master, nginx edge and tunnel start at boot and restart on failure.
The hosted VPS has a 60-second kernel panic recovery delay. Ubuntu can
schedule required update reboots for 04:00 UTC after checking for logged-in
OS users. Active game sessions may still experience an interruption.
See the [changelog](CHANGELOG.md) for the release checks and their scope.

## Interfaces

| Interface | Exposure | Purpose |
|---|---|---|
| `GET /healthz`, `GET /readyz` | public | process and capacity probes |
| `GET /status` | public | version, uptime, readiness, protocol support; no sensitive counts |
| `GET /v2/manifest` | public | signed canonical node identity and endpoints |
| `POST /v2/admission` | public, rate limited | short-lived grant bound to a P-256 identity key |
| `POST /v2/turn` | admitted clients | expiring TURN-only ICE server configuration |
| `POST /v3/turn` | V3-admitted clients | the same expiring ICE configuration, for a V3 grant (signed V3 manifest: `turnV3`) |
| `/v1/ws` | compatibility | preserved `particle-discovery/1` protocol |
| `/v2/ws` | public | secure session, opaque route, directed encrypted signaling |
| `/v2/node` | trusted nodes | `particle-node/1`; deploy behind inbound mTLS enforcement |
| `POST /v3/state-channels/lease` | admitted V3 route members | signed, short-lived client/authority lease |
| `GET /_api/state-channels/v1/{channel}/events` | leased clients | SSE intents down to authority or projections/receipts down to clients |
| `POST /_api/state-channels/v1/{channel}/intents` | leased clients | bounded intents; accepted only while an authority stream is connected |
| `POST /_api/state-channels/v1/{channel}/messages` | leased authority | projections/receipts; the relay never executes app reducers |
| `GET /_api/state-channels/v1/{channel}/snapshot` | leased route members | latest ephemeral authoritative projection |
| `GET /metrics` | loopback/admin token | Prometheus metrics without route/client identifiers |
| `GET /api/currency/v1/status`, `GET /api/currency/v1/supply` | public, settlement configured | settlement status and money report, signed by the settlement key |
| `POST /api/currency/v1/*` | Passport-signed requests, settlement configured | the ledger's wallet, transfer, compute, hosting, resource, demand, and exchange actions |
| `POST /v3/consensus` | native quorum configured; signed validator messages, authenticated financial requests | bounded first-party consensus transport and finalized proof retrieval |

V2 uses `HELLO(grant, identityKey, encryptionKey) -> CHALLENGE -> PROVE ->
SESSION_READY`. Peers receive only session ID, HPKE public key, and key ID for
members of the same opaque route. Directed offers, answers, and ICE candidates
use RFC 9180 P-256/HKDF-SHA-256/AES-128-GCM.

## Quick start (Python 3.11+)

The installers create a dedicated `.venv` and verify package hashes.
On Ubuntu 24.04 x86_64, the Linux installer requires CPython 3.12 and selects
`requirements-ubuntu2404-x86_64.lock`. On aarch64 it selects the Pi lock for
CPython 3.12 or the base lock and uvloop supplement for CPython 3.13.

```bat
install.bat
start.bat
```

```bash
chmod +x install.sh start.sh
./install.sh
./start.sh
```

Manual example for Ubuntu 24.04 x86_64 with CPython 3.12:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-ubuntu2404-x86_64.lock
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8080 \
  --workers 1 --ws websockets --ws-max-size 65536 --ws-max-queue 16 --ws-ping-interval 25 \
  --ws-ping-timeout 20 --ws-per-message-deflate false --limit-concurrency 192 \
  --backlog 256 \
  --proxy-headers --forwarded-allow-ips 127.0.0.1 \
  --timeout-graceful-shutdown 20 --no-server-header --no-access-log
```

`--ws websockets` is intentional for this pinned release: it is the Uvicorn
engine that enforces `--ws-max-queue 16`. The current Sans-I/O engine enforces
message size but maintains an unbounded ASGI receive queue, so switching it is
blocked until that queue can be bounded and the slow-reader gate is rerun.

Verify:

```bash
curl -i http://127.0.0.1:8080/healthz
curl -i http://127.0.0.1:8080/readyz
curl -s http://127.0.0.1:8080/status
curl -s http://127.0.0.1:8080/v2/manifest
```

## Tests

```bash
python -m venv .venv-dev
.venv-dev/bin/python -m pip install -r requirements-dev.txt
.venv-dev/bin/python -m pytest -q tests/test_v3.py tests/test_turn.py tests/test_state_channels.py tests/test_settlement_in_process.py
```

This runs standalone server checks for discovery, TURN, channels and
settlement. Full release qualification also uses WebOS clients and network
test drivers from the parent Particle Realms project. The changelog records
the private staging results for the published server source.

## Configuration

Start from `particle-masterserver.env.example`; keep the populated file and
keys outside the repository.

| Variable | Default | Meaning |
|---|---:|---|
| `PARTICLE_MAX_FRAME_BYTES` | 65536 | maximum WS message bytes |
| `PARTICLE_MAX_ROUTES_PER_SESSION` | 32 | opaque V2 routes per session |
| `PARTICLE_MAX_V1_ROUTES_PER_SESSION` | 8 | legacy V1 route limit |
| `PARTICLE_MAX_FANOUT` | 16 | maximum relay fanout |
| `PARTICLE_MAX_CONCURRENCY` | 128 | readiness/capacity limit |
| server `--limit-concurrency` | 192 | transport headroom above the 128-session application gate |
| `PARTICLE_MAX_JSON_DEPTH` | 16 | pre-decode JSON nesting limit |
| `PARTICLE_MAX_JSON_NODES` | 512 | decoded JSON structural-node limit |
| `PARTICLE_MAX_DEDUPE_ENTRIES` | 65536 | process-wide replay/dedupe entry ceiling |
| `PARTICLE_ADMISSION_CRYPTO_CONCURRENCY` | 8 | global P-256 admission work slots |
| `PARTICLE_ADMISSION_RATE_BURST` | 128 | per-address admission burst; accommodates the Pi gate behind one NAT |
| `PARTICLE_ADMISSION_RATE_PER_SECOND` | 2 | sustained per-address admission rate |
| `PARTICLE_ADMISSION_GLOBAL_BURST` | 256 | process-wide admission burst |
| `PARTICLE_ADMISSION_GLOBAL_PER_SECOND` | 32 | sustained process-wide admission rate |
| `PARTICLE_TURN_RATE_BURST` | 20 | per-address TURN credential request burst (`/v2/turn` and `/v3/turn` together) |
| `PARTICLE_TURN_RATE_PER_SECOND` | 1 | sustained per-address TURN request rate |
| `PARTICLE_TURN_GLOBAL_BURST` | 128 | process-wide TURN request burst |
| `PARTICLE_TURN_GLOBAL_PER_SECOND` | 16 | sustained process-wide TURN request rate |
| `PARTICLE_SETTLEMENT_CONFIG_FILE` | empty | settlement section JSON (`enabled: true`, `networkId`, `databasePath`, …); set, it mounts `/api/currency/v1` and opens the ledger |
| `PARTICLE_SETTLEMENT_KEY_FILE` | empty | the settlement service's P-256 key, apart from the node key; required with the config file |
| `PARTICLE_QUORUM_CONFIG_FILE` | empty | explicit quorum backend/trust configuration; mutually exclusive with authoritative-service configuration |
| `PARTICLE_SETTLEMENT_PERSISTENT_WRITER` | false | with a local settlement config, reuse one serialized SQLite writer until shutdown. Requires a serialized SQLite build and retains per-transaction WAL, FULL synchronization and storage admission. |
| `PARTICLE_SETTLEMENT_RATE_BURST` | 120 | per-address settlement request burst |
| `PARTICLE_SETTLEMENT_RATE_PER_SECOND` | 10 | sustained per-address settlement request rate |
| `PARTICLE_SETTLEMENT_GLOBAL_BURST` | 512 | process-wide settlement request burst |
| `PARTICLE_SETTLEMENT_GLOBAL_PER_SECOND` | 64 | sustained process-wide settlement request rate |
| `PARTICLE_SIGNAL_GLOBAL_BURST` | 512 | process-wide signed-signal verification burst |
| `PARTICLE_SIGNAL_GLOBAL_PER_SECOND` | 256 | sustained process-wide ECDSA signal verification rate |
| `PARTICLE_MESSAGE_GLOBAL_BURST` | 2048 | process-wide pre-parse WebSocket message burst |
| `PARTICLE_MESSAGE_GLOBAL_PER_SECOND` | 1024 | sustained process-wide WebSocket message rate |
| `PARTICLE_OUTBOUND_SEND_TIMEOUT_SECONDS` | 5 | control/relay write deadline before slow-client closure |
| `PARTICLE_ROUTE_LEASE_SECONDS` | 90 | route descriptor lease |
| `PARTICLE_PROOF_DEADLINE_SECONDS` | 10 | traffic-independent proof deadline |
| server `--ws-max-queue` | 16 | WebSocket inbound queue target |
| `PARTICLE_OUTBOUND_QUEUE_FRAMES` | 64 | per-session writer frame budget |
| `PARTICLE_OUTBOUND_QUEUE_BYTES` | 262144 | per-session writer byte budget |
| `PARTICLE_NODE_ID` | `particle-node-dev` | stable signed node identity |
| `PARTICLE_ADVERTISE_V2` | true | signed V2 advertisement; set false for rollback while V1 remains live |
| `PARTICLE_SIGNING_KEY_FILE` | empty | P-256 signing key; required in production |
| `PARTICLE_NETWORK_ROOT_ID` | development root | pinned root reference |
| `PARTICLE_NETWORK_ROOT_VERSION` | 1 | monotonic trust-root revision |
| `PARTICLE_NETWORK_ROOT_ROLLBACK_VERSION` | 0 | explicitly authorized rollback revision |
| `PARTICLE_SIGNING_KEY_ACTIVATES_AT` | 0 | node-key activation epoch seconds |
| `PARTICLE_SIGNING_KEY_EXPIRES_AT` | 2147483647 | node-key expiry epoch seconds |
| `PARTICLE_TURN_DISABLED` | false | explicit healthy direct/STUN-only mode; overrides every relay provider and performs no provider I/O |
| `PARTICLE_CLOUDFLARE_TURN_KEY_ID` | empty | backend-only 32-character Cloudflare Realtime TURN key identifier |
| `PARTICLE_CLOUDFLARE_TURN_API_TOKEN` | empty | backend-only 64-character TURN-key token; never sent to clients or logged |
| `PARTICLE_CLOUDFLARE_TURN_TIMEOUT_SECONDS` | 5 | upstream credential-generation deadline, validated from 0.1 to 15 seconds |
| `PARTICLE_TURN_URLS_JSON` | `[]` | TURN/TURNS URLs for expiring coturn REST credentials |
| `PARTICLE_TURN_SHARED_SECRET` | empty | coturn `static-auth-secret`, kept outside the repository |
| `PARTICLE_TURN_SHARED_SECRETS_JSON` | `[]` | overlapping `{id,secret,activatesAt,expiresAt}` TURN secrets for rotation |
| `PARTICLE_TURN_SERVERS_JSON` | `[]` | static-provider compatibility when REST secret is unset |
| `PARTICLE_TURN_TTL_SECONDS` | 600 | client credential lifetime; Cloudflare mode requires 300 to 86400 seconds |
| `PARTICLE_METRICS_TOKEN` | empty | bearer token for non-loopback metrics |
| `PARTICLE_NODE_MESH_ENABLED` | false | enable trusted maximum-eight-node mesh |
| `PARTICLE_TRUSTED_NODES_JSON` | `[]` | trusted endpoints, manifests, and pins |
| `PARTICLE_NODE_MESH_REQUIRE_MTLS` | true | fail closed unless the reverse proxy verified a client certificate |
| `PARTICLE_NODE_MESH_MEMBERSHIP_EPOCH` | 1 | operator-controlled topology generation shared by every trusted node |
| `PARTICLE_NODE_MESH_SUSPICION_SECONDS` | 10 | quorum observation delay before removing a node from rendezvous ownership |
| `PARTICLE_NODE_MESH_MAX_CLOCK_SKEW_SECONDS` | 30 | reject stale node state and fail readiness on excessive skew |
| `PARTICLE_NODE_MESH_MAX_PENDING_OPERATIONS` | 1024 | process-wide outstanding node query/ack ceiling |
| `PARTICLE_NODE_MESH_MAX_ROUTE_DESCRIPTORS` | 16384 | hard cap for replicated descriptors and discovery cache |
| `PARTICLE_NODE_MESH_PROXY_TOKEN` | empty | secret attestation shared only by the mTLS proxy and application |
| `PARTICLE_READINESS_REQUIRE_TURN` | false | require configured TURN before reporting ready; production example enables it |
| `PARTICLE_ALLOWED_ORIGINS_JSON` | production origins | allowed browser WS origins |
| `PARTICLE_PUBLIC_STATE_SSE_URL` | public base + `/_api/state-channels/v1` | signed public SSE/HTTP endpoint advertised to V3 clients |
| `PARTICLE_STATE_SSE` | true | advertise and serve the standard browser State Channel transport |
| `PARTICLE_STATE_SSE_LEASE_TTL_SECONDS` | 60 | signed lease lifetime; cannot exceed the live route lease |
| `PARTICLE_STATE_SSE_MAX_CHANNELS` | 4096 | process-wide ephemeral channel ceiling |
| `PARTICLE_STATE_SSE_MESSAGES_PER_CHANNEL` | 2048 | bounded replay records retained per live channel |
| `PARTICLE_STATE_SSE_MAX_MESSAGE_BYTES` | 262144 | maximum intent/projection/receipt HTTP body |
| `PARTICLE_STATE_SSE_MAX_CONNECTIONS` | 4096 | process-wide SSE subscriber ceiling before proxy limits |
| `PARTICLE_STATE_SSE_HEARTBEAT_SECONDS` | 10 | idle SSE heartbeat interval |
| `PARTICLE_STATE_SSE_CHANNEL_IDLE_SECONDS` | 600 | cleanup delay after the final subscriber leaves |
| `PARTICLE_STATE_SSE_RATE_BURST` | 64 | lease/publish application burst budget |
| `PARTICLE_STATE_SSE_RATE_PER_SECOND` | 16 | sustained application publish budget |

### Standard State Channel transport

SSE is enabled by default, but it is not an ambient public room. A client must
first complete the signed V3 `HELLO -> CHALLENGE -> PROVE` flow, attach the
same opaque route, obtain a `state-channel-sse` admission capability, and sign
its exact channel/role lease request. Every lease is bound to that device-key
hash, route tag, channel ID, role, and expiry. Route detachment or session loss
invalidates it immediately.

The process keeps only a bounded replay window and latest projection in memory.
It does not run reducers, choose authority, persist Realm data, or turn a static
Cloudflare Pages upload into a server. Static hosting can ship the browser
client, while SSE, admission, rendezvous, and TURN still require this origin
service (or an explicitly implemented equivalent Cloudflare Worker/Durable
Object deployment).

### TURN provider selection

`PARTICLE_TURN_DISABLED=true` is an explicit direct/STUN-only mode. It takes
precedence over every configured relay provider, never reads or contacts a
provider, and makes `/v2/turn` return only the frozen public STUN set with
`mode: "direct"` and `relayAvailable: false`. Set
`PARTICLE_READINESS_REQUIRE_TURN=false` with this mode. Peers behind restrictive
NAT or firewalls may be unable to connect because no relay is available.

Cloudflare Realtime TURN is selected when, and only when, both
`PARTICLE_CLOUDFLARE_TURN_KEY_ID` and
`PARTICLE_CLOUDFLARE_TURN_API_TOKEN` are populated. The key ID is exactly 32
safe ASCII letters, digits, underscores, or hyphens; the token is exactly 64
characters from the same alphabet. A partial pair fails startup. Once selected,
Cloudflare is authoritative: an upstream timeout, authentication error, unsafe
response, or malformed credential fails closed and never falls back to retained
coturn/static settings. Clear both Cloudflare fields together to deliberately
return to a legacy provider.

The permanent token stays only in the root-owned systemd environment file. The
backend calls the fixed
`https://rtc.live.cloudflare.com/v1/turn/keys/{key-id}/credentials/generate-ice-servers`
endpoint
and returns only bounded, short-lived TURN/TURNS credentials to admitted
clients. It rejects redirects, oversized or duplicate-key JSON, mixed provider
hosts, and URLs outside the documented Cloudflare allowlist. Browser-blocked
port 53 URLs and the STUN-only entry are removed; issued coverage must retain
UDP 3478 and TURN-over-TLS on TCP 443.

The service caps managed credentials at 24 hours even though Cloudflare
documents a 48-hour provider maximum. The default is ten minutes so clients can
refresh well before expiry. Cloudflare-managed TURN needs no inbound Pi port,
router forwarding, public TURN DNS record, certificate, or coturn daemon. See
[Cloudflare credential generation](https://developers.cloudflare.com/realtime/turn/generate-credentials/)
and the [service port table](https://developers.cloudflare.com/realtime/turn/).
Self-hosted coturn and static ICE configuration remain supported when the
Cloudflare pair is absent.

Generate a node key with:

```bash
python generate_signing_key.py --output /etc/particle-masterserver/node-signing-key.pem
```

See `TRUST_AND_ROTATION.md` for overlapping key activation, rollback metadata,
and offline recovery. The initial node mesh is fully connected, limited to
eight trusted nodes, uses rendezvous hashing for primary/replica route owners,
and replicates only expiring descriptors and encrypted signal envelopes.

## Client endpoint entry

```json
{
  "url": "wss://your-domain/v2/ws",
  "serverKeyPin": "<sha256-of-node-signing-public-key>",
  "networkRootId": "particle-network-root-v1",
  "networkRootVersion": 1,
  "networkRootRollbackVersion": 0,
  "allowLegacyV1": false,
  "priority": 1,
  "enabled": true
}
```

During a signing-key rotation, use `serverKeyPins` instead of `serverKeyPin`.
Each entry is `{ "pin", "activatesAt", "expiresAt", "revoked" }`; the daemon
accepts only a currently active, non-revoked pin and also enforces the key's
signed activation window from the manifest. Ship both old and new entries for
the overlap, then revoke/remove the old entry in the next monotonic root release.

An endpoint may use V1 only when `allowLegacyV1` is explicitly true. BitTorrent
fallback configuration is separate and unchanged.

## Deployment

- Raspberry Pi reference: `PI5_SETUP.md`
- systemd: `systemd/particle-masterserver.service`; its one writable path is the
  state directory `/var/lib/particle-masterserver`, used only by the opt-in
  settlement ledger
- Cloudflare Tunnel example: `cloudflared/config.yml.example`
- Direct/STUN-only: explicit rollback/diagnostic mode; no relay credentials,
  provider request, inbound relay forwarding, or relay availability
- Cloudflare Realtime TURN: r7/r8 managed relay; credentials stay in the
  backend environment and outbound HTTPS replaces inbound relay forwarding
- coturn allocation/bandwidth/peer-network hardening:
  `coturn/turnserver.conf.example` (optional self-hosted/rollback provider)
- TLS/mTLS termination: use the dedicated `node-discovery` hostname from the
  nginx example. It requires a trusted client certificate and overwrites both
  `X-SSL-Client-Verify` and `X-Particle-Node-Proxy-Token`; the application
  constant-time verifies both signals before parsing a node hello, then verifies
  the pinned signed manifest. Generate the proxy token with `openssl rand -hex 32`
  and set the same value in the installed nginx config and service environment.
  The public hostname and Cloudflare Tunnel example return 404 for `/v2/node`.
- `nginx/particle-masterserver.conf.example` is the reference TLS/mTLS edge and
  deliberately does not expose `/metrics`. It bounds connections, request rate,
  headers, bodies, slow clients, upstream connection time, and TLS session work.
  Edge access logs are disabled so request floods cannot become disk-exhaustion
  attacks; operational counters remain available through protected `/metrics`.
  Its per-IP ceiling of 160 preserves a 128-client run behind one NAT; lower it
  for deployments that do not require that topology.

DoS protection is layered. Nginx or the provider edge limits initial HTTP and
WebSocket upgrade pressure; Uvicorn bounds its accept backlog, concurrent work,
WebSocket message size and receive queue; the application independently limits
sessions, proof time, JSON complexity, operations, routes, fanout, admission
cryptography and outbound queues. The browser daemon also bounds streamed HTTP
responses, inbound crypto work, routes, pending directed messages, local signal
rate and `WebSocket.bufferedAmount`. A pinned server that sends binary,
oversized, malformed, or queue-flooding input fails closed.

The second audit also caps proof verification at three attempts per socket,
places aggregate message admission before JSON decoding, places per-session and
global signal budgets before ECDSA verification, caps replay/dedupe cardinality,
actively closes stale receives, and gives every application send a deadline.
The client coalesces concurrent TURN/admission refreshes and requires 30 stable
seconds before reconnect backoff resets, preventing accept-then-close loops.
Authenticated node links also use a single-claim guard so a duplicate mTLS and
manifest-authenticated connection cannot orphan an older receive loop.

The third audit separates public TLS from node mTLS, adds proxy-to-application
attestation, blocks the node endpoint at the public tunnel, and caps outstanding
node operations, replicated descriptors, discovery responses, and descriptor
caches. Remote leases must fit the configured lease/skew window and cannot
reuse a local or differently owned session ID. Mesh shutdown cancels pending
futures and clears every ephemeral registry. The service sandbox drops all
Linux capabilities and restricts process visibility, IPC, realtime scheduling,
kernel logs, and reboot controls. The TURN reference also denies IPv6 loopback,
ULA, link-local, and multicast peers.

The locked Uvicorn release intentionally uses `--ws websockets`: current
Uvicorn documents `--ws-max-size`, `--ws-max-queue`, and compression control
for that implementation, while its newer SansIO path does not yet expose the
same complete set of resource controls. Re-test those controls before changing
the protocol implementation or upgrading past the lock file.

Provider WAF rules do not replace application WebSocket limits. Cloudflare
documents that security controls apply to the initial upgrade request but do
not inspect frames after HTTP 101. The implemented limits follow the resource
guidance in [RFC 6455 section 10.4](https://datatracker.ietf.org/doc/html/rfc6455#section-10.4),
[nginx connection limiting](https://nginx.org/en/docs/http/ngx_http_limit_conn_module.html),
[nginx request limiting](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html),
and [websockets memory guidance](https://websockets.readthedocs.io/en/stable/topics/memory.html).
HTTP 429 responses include `Retry-After` as described by
[RFC 6585](https://www.rfc-editor.org/rfc/rfc6585.html#section-4). Proxy-derived
client addresses are accepted only from loopback, following
[Uvicorn's trusted-proxy guidance](https://www.uvicorn.org/deployment/#proxies-and-forwarded-headers).
The origin disables unnecessary HTTP/2 multiplexing; if an operator re-enables
it, keep nginx patched and configure finite streams/requests per the
[nginx HTTP/2 module](https://nginx.org/en/docs/http/ngx_http_v2_module.html).

For optional coturn, configure every active secret from `PARTICLE_TURN_SHARED_SECRETS_JSON`
as a coturn REST shared secret during the overlap. `/v2/turn` uses the newest
active secret and a random per-grant pseudonym, avoiding stable identity material
in TURN logs. The browser daemon renews admission before refreshing credentials.
The reference coturn configuration independently caps four allocations per
credential, 128 allocations globally, per-session and aggregate bandwidth,
allocation setup time, and relay ports. It disables unused TCP-relay, DTLS,
RFC 5780, multicast, CLI, and verbose logging surfaces and denies private peer
networks reachable from the relay host. Coturn documents these controls in its
[current turnserver reference](https://github.com/coturn/coturn/blob/master/README.turnserver).

## Existing mesh tester release gate

```bash
python ../tests/network/mesh_test.py --protocol v2 \
  --url wss://discovery.example.com/v2/ws \
  --server-key-pin <pin> --route-secret <shared-invite> \
  --clients 128 --duration 3600 --signal-rate 2 \
  --slow-clients 4 --disconnect-every 300 \
  --gate pi-128 --metrics-token <admin-token> \
  --evidence-signing-key /secure/evidence-witness.pem \
  --json-out particle-mesh-evidence.json
python ../tests/network/validate_mesh_evidence.py particle-mesh-evidence.json \
  --witness-key /secure/evidence-witness-public.pem
```

Tester exit codes are `0` pass, `1` failed assertion/runtime, and `2` invalid
invocation or missing dependency. The browser gate at
`tests/network/mesh-test.html` covers direct/forced-relay DataChannels, RTT,
TURN refresh, ICE restart, reconnect, and evidence export. Generate the
deployable copy from the same source with:

```bash
python tests/network/build_mesh_test_deploy.py
```

The Pi hard gate is 128 clients for 60 minutes. The 500-client, 15-minute run
remains report-only until it meets the same thresholds.
