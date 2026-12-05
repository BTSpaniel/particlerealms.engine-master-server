# Realm Network V3 federation contract, revision 2

This contract describes the implemented V3 rendezvous and optional federated SSE
relay. It does not turn a master into a Realm application authority or a wallet
settlement authority. Operators may join an explicitly trusted network or configure
an independent root. No operator domain, provider, or built-in root is privileged.

## Game directory and match reservations

Enable `PARTICLE_GAME_SERVICE_ENABLED` on participating V3 masters. Federated
masters must name the same `PARTICLE_GAME_ISSUER_NODE_ID` and pin that node on
their authenticated node links. A standalone master can use itself. The signed
manifest advertises contract version 1, its endpoint, issuer, key pin and
membership epoch. Route clients to the shared issuer through existing bounded
node RPC. Loss of that route makes new reservations unavailable. The service
keeps ephemeral rooms in the issuer process, so use one process for its signing
identity. Enable the capped network registry at the issuer. Each startup
commits a new owner generation. The previous process loses authority even if
it still has live sessions. A 22-second monotonic startup fence lets previous
host leases expire. Restart ends active rounds. A missing registry refuses
new authority.

`POST /v3/games` accepts a V3 opaque-rendezvous grant, uncompressed P-256
`publicKeyHex`, signed `command` and raw P1363 `signatureHex`. Sign canonical
JSON with format `realm-game-command-v1`, networkRootId, gameId, protocolMajor,
issuedAt in Unix seconds, requestId, operation and body. Retry uncertain writes
with the identical signed command. Receipts are bounded and retained through
request expiry. The ingress signs its result and returns the common issuer's
original signature as `authorityProof`; peers verify the latter against the key
pin and context on their own signed ingress manifest.

Use create, join and browse for private codes and public rooms. Public listings
contain available seat counts and opaque session IDs, in pages of 32. Pass the
returned nextCursor as after. Quick Play uses quickplay and cancel with a
caller-owned ticketId of Unix issue seconds, a hyphen and 16–64 URL-safe random
characters. A waiting player polls with a fresh requestId and the original
ticket. Before admission to pairing or cancellation, the issuer commits a
scoped ticket hash and generation. Reopening the registry fences the previous
writer and refuses tickets reserved by an earlier generation. The 90-second
expiry is fixed by the ticket ID, so recycling an old ID after tombstone
pruning also fails. A cold or memory-only registry holds Quick Play for 92
seconds to exhaust any previous ticket window. Private codes,
device keys and ticket IDs do not appear in public listings.

Game registrations use the existing capped registry database at the issuer.
Registering a game requires a signed registerPublisher request with its HTTPS
origin. Serve `/.well-known/realm-game-publisher-v1/<gameId>.json` from that
origin with format `realm-game-origin-v1`, networkRootId, gameId and publicKeyHex.
Each non-built-in ID starts with that origin's reversed DNS name and a dot.
The verifier pins a public unicast address, validates TLS and limits response
size and time. Corporate proxies and redirects have no role in verification.
Renew registrations before their 24-hour expiry. Configured P-256 keys in
`PARTICLE_GAME_OPERATOR_KEYS_JSON` may reviewPublisher or revokePublisher.
Revocations persist in the registry. Explicit built-in IDs default to os.golf.
Allow participating standalone web frontends through the operator's browser
origin policy. A publisher is not added to the master membership set.

Use start to seal a roster, resume to inspect a held seat, renew to obtain a
20-second host lease and end or leave for intentional exit. Players can sign
`realm-game-checkpoint-ack-v1` over networkRootId, gameId, protocolMajor,
sessionId, epoch, sequence and the SHA-256 checkpoint. The host posts checkpoint
with the signatures after collecting them over the mesh. A migration needs
the last committed checkpoint, an admitted successor and the expired lease
plus a two-second skew margin. It advances the epoch and removes the previous
host seat. Devices must suspend host commands on lease expiry. A missing
checkpoint or unavailable issuer leaves the session without a new authority.
Public publishing, staging on independent machines and peer gameplay have
their own verification gates.

## Network and route boundaries

Every node uses its own signing identity and process instance. Mesh peers are
explicitly pinned in `PARTICLE_TRUSTED_NODES_JSON`; production links use the
existing mTLS node listener, bind each verified client-certificate SHA-256
fingerprint to its configured node, and prove the pinned signing key over a fresh
challenge. The root ID, root version, rollback version and mesh membership epoch
must match. Public ingress must not expose `/v2/node`.

V3 route descriptors use `particle-v3-route-descriptor/1`, are signed by their
origin node, expire with route membership, and bind the browser identity and
encryption keys to the exact route. Remote rendezvous retains and verifies the
original browser signature. V2 routing is preserved. V3 discovery shares bounded
descriptor and pending-operation capacity with V2.

An SSE logical channel is `(networkRootId, routeTag, channelId)`. Local storage is
route scoped; matching human-readable channel IDs on different routes cannot
share snapshots, records or authority presence. Joining a route requires the
existing proven V3 browser session. Every public HTTP operation rechecks that
membership at its attached master.

## Explicit Realm authority

Federated authority uses an existing `realm-authority-lease-v1` issued to the
browser's key-controlled Realm identity and permitting `state-channel.publish`.
The lease issuer must appear in the common issuer's
`PARTICLE_STATE_SSE_AUTHORITY_ISSUERS_JSON`, a map from Realm ID to approved raw
P-256 public keys. An empty map does not authorize anybody. Ordinary route
membership and the HTTP role string never grant federated authority.

The same approved issuer signs `particle-state-channel-authority-binding/1` over
the complete root tuple, Realm ID, opaque route, channel, lease ID and holder key.
`createStateChannelAuthorityProof()` in the browser uses the existing Realm lease
implementation to make this binding. It does not add an election or trust on first
use. The holder must be the daemon's device signing key.

`createStateChannelSseLeaseProvider()` accepts `authorityProof` or an asynchronous
`authorityProofProvider`, plus optional `ownerNodeId` and `ownerInstanceId`.
By default the attached node and its verified manifest's `nodeInstanceId` are
requested. Selecting another owner requires that owner's verified process
instance. Proof renewal belongs to the existing Realm authority policy.

## One durable relay owner

Configure the same `PARTICLE_STATE_SSE_RELAY_AUTHORITY_NODE_ID` on participating
masters. That explicitly pinned common issuer must have a configured registry
database and approved Realm issuers. Its companion lease tables use the registry's
existing transaction lock, storage cap, durable transaction and close lifecycle.
There is no secondary uncapped database or distributed leader election.

The browser signs its lease request, including the authority proof hash, owner
node ID and owner process instance. The common issuer serializes claims by logical
channel. Renewing the same holder, authority lease, fence, node and process keeps
the transport epoch. Changing any ownership component waits for the preceding
lease expiry plus the configured clock-skew margin and increments the epoch.
Older authority fences and conflicting leases at the same fence are rejected.
Duplicate signed requests have bounded durable receipts.

The signed `particle-state-channel-owner-lease/1` binds the root tuple, membership
epoch, route, channel, Realm, holder, authority lease/fence, owner node/process,
transport epoch and validity interval. A replacement process has a fresh random
instance and cannot reuse the previous process's grant, even with the same node
key. Old grants cannot write to the new process. Higher transport epochs reset
retained broker state and generation.

Defaults are a 30-second relay lease and 2-second maximum clock skew. Before any
grant becomes writable, its owner process calls `owner.check` on the pinned common
issuer through the existing correlated, authenticated node RPC. The request is
`{routeTag, channelId}`; the response is `{ownerGrant, issuerNow, clockSkewMs}`.
`ownerGrant` must exactly match the durable current grant, including process
instance and epoch. `issuerNow` is integer milliseconds within that grant's valid
window; `clockSkewMs` is the issuer's bounded clock-drift allowance (1,000–29,000).
Neither lookup nor check renews a grant.

The owner captures monotonic time **before** sending the check. Its local deadline
is that start time plus `(expiresAt - issuerNow - margin) / 1000`, with margin the
larger of issuer and owner skew allowances. Request and response delays consume
this interval. A late response cannot activate the owner. The exact grant's
activation is cached only until this deadline, rechecked inside the broker's
publication commit lock, and bounds stream lifetime. Initial absolute clock
offset therefore cannot extend a writable grant; a browser's cached grant cannot
activate an owner without contacting the issuer. A partitioned owner may use its
already activated grant only until its existing deadline. The issuer still waits
through expiry plus skew before changing ownership. Its bounded wall-clock drift
and the two skew margins prevent overlap with an activated predecessor.

Wall-clock movement outside the monotonic-clock bound fails closed. Synchronized
clocks remain necessary for normal token availability; this is not a Byzantine
clock protocol. Never clone or roll back the common issuer's live database into
a second active issuer. Process monotonic clocks must advance reliably; the
existing wall-versus-monotonic guard rejects suspension-induced divergence.

Revision 2 requires `owner.check` and advertises
`stateChannelOwnerActivationVersion: 1` in the signed V3 service manifest. Older
issuers that reject the operation produce `relay-owner-activation-unsupported`;
missing, malformed or unavailable checks fail closed. An advertisement alone
never activates ownership. Upgrade or drain **all writable owners and the common
issuer together**; mixed old/new writable ownership is not supported. Browser
owner-grant objects and V1/V2 application payloads remain unchanged.

Every common-issuer process waits **150 seconds of monotonic time** before
creating or renewing any owner grant. This also applies to an empty registry:
the issuer cannot distinguish first installation from lost lease rows while old
signed grants survive elsewhere. The interval covers the protocol maximum
120-second lease plus the historically permitted integer skew of up to 29 seconds,
rounded upward; reducing current lease/skew configuration does not shorten it.
Wall-clock jumps cannot satisfy the wait. Exact cached claim retries and read-only
lookup may return an existing, unextended grant during this period, but no new
signed validity window is created. Normal renewal resumes after the wait.

During warmup, lease acquisition returns `503 relay-authority-startup-quarantine`
with `Retry-After` equal to the remaining whole seconds, including through a
different attached master. Local issuer readiness exposes the same warmup state;
deployment readiness budgets must allow it. Browser SSE acquisition retries both
initial connection and reconnection with backoff capped at 30 seconds until
stopped, then completes authority subscription and snapshot recovery. Application
commands are not automatically replayed. Long outages still require the existing
Realm authority proof provider to renew its proof before expiry. Realm authority
leases have an issuer-selected `expiresAt`, not a built-in one-hour lifetime.
The standard server transport resolver forwards `authorityProofProvider` to the
NetworkDriver; the callback runs at every acquisition attempt, including retries
before initial SSE setup succeeds. It must acquire an authorized renewed lease
and matching route binding independently of transport connection. The mesh
authority coordinator and AuthorityLeaseManager do not mint or renew this issuer
proof. A static expired proof stays unauthorized; retries cannot extend it.
After warmup, readiness also reports `state-relay-clock-unstable` or
`relay-authority-clock-unstable` when the corresponding existing monotonic clock
guard blocks requests. `/healthz` remains live. Reading readiness neither renews
leases nor resets clock anchors; a clock failure has no promised retry deadline.

Browser publication admission is bounded to 32 queued/in-flight records, with
256 KiB aggregate serialized ordinary payloads and a separate 1 MiB aggregate
snapshot allowance. The allowance permits a full recovery snapshot without
charging it to the replay-sized ordinary queue. Overload rejects explicitly and
never renumbers messages. Failed or rejected projections require a current
authority snapshot through the existing reconnect/resume-control path; obsolete
queued patches reject explicitly. Up to eight HTTP requests may run concurrently,
each with a 15-second deadline and a 2 MiB response ceiling. Stop aborts active
requests. Unknown command outcomes are never automatically replayed. The
application's issuer proof callback must itself bound any external issuer I/O.

This introduces a deliberate 2.5-minute issuer startup availability delay. Safety
still requires a unique active common signing authority, reliable monotonic
clocks and bounded wall-clock drift on the issuer and owners. Clock synchronization
also keeps existing browser and edge token checks available. A still-running partitioned duplicate issuer holding
the same signing key can continue minting grants; no finite startup wait makes
that unsupported deployment safe. Losing the registry also loses its epoch
history, so restoring the preserved database remains the supported recovery.

If the common issuer is unreachable, no new lease or renewal is invented. Existing
grants work only until their safety deadline. The common issuer is therefore an
explicit availability dependency. The in-memory Realm state remains in the
browser authority; moving the relay requires its snapshot rehydration. There is
no automatic replay of application commands and no promise of seamless failover.

## Publication and transport wire contracts

The HTTP V1/V2 application message body is unchanged. The browser signs a
`particle-state-channel-publication/1` envelope containing root ID, route, channel,
Realm lease ID, transport epoch, nonce, timestamp and `messageHash`.
`messageHash` is SHA-256 of the **exact UTF-8 HTTP JSON body bytes**. It is not a
Python reserialization or a hash of a newly canonicalized application message.
This preserves fractional values, exponent spellings and Unicode. The envelope
itself uses the existing canonical signed-schema encoding; its format string
identifies the versioned publication domain.

The attached master forwards the original body string. The owning master parses
that string with structural/byte bounds, checks the holder signature, nonce,
current grant and role, and rechecks lease/proof validity under the broker commit
lock. It consumes the publication nonce only after patch validation and memory
admission, at that same synchronous commit boundary. Rejected patches and
capacity failures preserve the nonce; concurrent identical retries commit once.
Forwarding masters cannot mint a holder signature using a bearer lease. Approved
relay owners remain trusted to serve retained/merged snapshots correctly; this
contract does not add a browser-verifiable signed aggregate snapshot chain.

HTTP headers are `X-Particle-State-Owner` and, for authority publication,
`X-Particle-State-Publication`, each a bounded base64url JSON envelope. EventSource
passes the owner grant as `ownerGrant` beside its existing lease token. CORS must
permit both headers. Internal RPC fragments these operations over authenticated
node links without raising the existing frame limit. Assemblies, requests,
workers, raw retained bytes and abandoned subscriptions are bounded and expire.

The public lease response adds `resumeVersion: 1`, and when configured,
`federationVersion: 1` plus the owner grant. The signed manifest pins the common
issuer and advertises its membership epoch. The browser verifies the grant
against that pin and refuses a silent federation downgrade.

Numeric SSE IDs remain unchanged. The named `state-channel-control` event uses
`particle-state-channel-control/1` with a random generation and `ready`/`reset`.
Generation changes, an ahead cursor and replay gaps trigger snapshot recovery.
Authorities republish in publication order; clients wait for a snapshot before
applying further patches. Unconfigured local SSE retains the previous lease
request contract and V1/V2 payloads. Legacy browsers cannot perform the new
federated authority proof flow and need the coordinated browser update.

## Resource and conformance gates

The default broker cap is 32 MiB of conservatively accounted retained objects.
Snapshots must fit both a 1 MiB retained limit and a 1 MiB serialized limit.
Rejected unsafe patches or capacity overruns do not mutate the record sequence or
snapshot. Replay batches target 32 records/256 KiB; one already-admitted larger
record is delivered alone to preserve forward progress. RPC has its own bounded
transient reservation, separate from broker retained state.

The targeted Python suite covers local isolation/atomicity/restart recovery,
actual two-node message forwarding, HTTP route checks, signed body tampering,
renewal and post-expiry takeover, process replacement, common-issuer failure,
clock instability, commit-time expiry, V2 compatibility and V3 rendezvous.
These tests use in-memory SQLite and in-memory sockets, not a live deployment.

`tests/state-channel-sse-recovery-test.html` exercises browser recovery behavior.
`tests/state-channel-federation-proof-test.js` exports `proofFixture` from browser
WebCrypto and the actual Realm lease helpers;
`Masterserver/tests/state_channel_browser_proof.py` validates that public fixture
in Python, including float/Unicode body hashes. Real-browser execution, real
mTLS connections, nginx/Cloudflare SSE behavior, physical network partitions,
clock discipline, VPS load and live migration remain separate deployment gates.

## Shared-ledger settlement networks

A registry descriptor alone does not admit a network to a settlement service.
The settlement administrator must add `networkPolicies` entries shaped as
`{"networkId": "approved-network", "pricingPolicy": {"revision": 1, "fees": []}}`.
The primary `networkId` remains part of immutable ledger genesis and cannot be
changed to create an alias. Aliases share the same authoritative database,
balances, outputs and ledger ID; an independently writable copy is not a replica.

The existing `pricingPolicy` remains the primary network policy. A primary entry
in `networkPolicies` must agree with it if both are supplied. Each network has its
own monotonic fee policy revision/history. Identical revision numbers across
different networks are permitted. Reusing one network's revision for different
fee terms or rolling its revision backward is rejected, including after retirement.

V2 signed requests bind both the selected approved network and the ledger ID.
Signed responses mirror the request network. V2 transfer/exchange quotes include
that network, ledger, policy revision, fee lines and maximum debit; a prepared
quote cannot be submitted under another network's pricing context. Its already
accepted terms remain fixed until expiry even if an active policy is subsequently
updated. Legacy V1 requests remain in the original primary network namespace.

New monetary transactions executed by V2 requests emit
`particle-currency-ledger-receipt-v3`, retaining the previous receipt fields and
adding `ledgerId`. Receipt `networkId` remains the canonical genesis network.
Existing signed V1/V2 receipts are never rewritten. Supply reports likewise remain
canonical ledger records and must not be counted once for each network alias.

Migration `0012_network_aliases` persists historical approvals and per-network
pricing histories. Removing an alias denies new operations through it, except
`wallet.operation` reconciliation. Exact committed monetary retries retain their
original network envelope. Current active aliases may reconcile a historical
original request from a retired alias. New recovery commands for already funded
swaps/bridges use a currently approved same-ledger network; retirement does not
authorize new spending through the old alias. Quorum configuration hashes include
the approved network policies so validators cannot silently disagree on pricing.
