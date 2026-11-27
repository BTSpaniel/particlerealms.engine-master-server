# Wallet and ledger interoperability contract, revision 1

This contract describes the implemented wallet/settlement wire formats and recovery
boundaries. A version in a URL does not upgrade the signed envelope inside it.
Deployments must qualify the browser and target runtime before production cutover.

## Versions and identity

| Object | Compatibility contract |
| --- | --- |
| Request/response V1 | Existing `particle-currency-request-v1` and response V1 remain supported in service mode. The original network and service key remain required. There is no inferred ledger binding. |
| Request/response V2 | Signed `ledgerId` and `networkId` are mandatory. Responses echo the original request network, request ID and ledger, and bind `requestDigest` to the exact signed request body. Existing endpoint paths remain `/api/currency/v1/...`. Quorum accepts V2 only. |
| Receipt V1/V2 | Historical signed records remain unchanged. Legacy receipt checks retain their strict network match. |
| Receipt V3 | New V2 transactions produce `particle-currency-ledger-receipt-v3`. Its `ledgerId` is authoritative; `networkId` is the immutable primary genesis network, including transactions requested through an approved alias. |
| Supply report V2 | The report retains the primary network namespace and binds `ledgerId`; an approved alias validates the ledger and settlement authority. V1 remains network-bound. |

The ledger ID identifies immutable genesis, not a server URL or display label.
Explicitly approved network aliases may share one ledger, assets and balances while
having different pricing policies. Browser selection is `(ledgerId, networkId)`.
Legacy `selectedLedgerId` configuration works only when that selection is unique;
otherwise `selectedNetworkId` is required. Aliases of one ledger must agree on the
settlement authority and mode. Selecting another ledger never imports its balance,
pending intents or automatic payment failover.

V3 receipt bodies retain transaction ID, sequence, kind, reference, creation time,
inputs, outputs and optional `minted`/`burned` from the existing receipt dialect,
and add the ledger binding. A network label is never substituted into an already
signed historical record.

## Authority, endpoints and prices

A user pin or verified network descriptor approves the settlement authority and
endpoint list. Service mode verifies its pinned P-256 key. Quorum mode requires
explicit Comet chain/genesis/checkpoint trust and its trusting period. The main
network registry aggregates reports; its presence does not authorize settlement,
asset issuance, bridge policies or price administration.

Requests fail over only among approved endpoints of their selected descriptor on
the same ledger. Service-mode endpoints must reach one authoritative ledger store,
or a correctly fenced active/passive service. Independently writable databases
with copied genesis and signing keys are not replicas; see the
[federation contract](../deployment/realm-network-v3/FEDERATION.md).
Recovery retains the original signed network context. A retired
known alias permits exact previously recorded monetary retries and
`wallet.operation`; new work uses a currently active approved alias. An unresolved
quote from another context must not be relabelled and submitted there.

Quotes bind the network, ledger, policy revision, explicit fee asset/recipient and
maximum debit. A numeric descriptor pricing revision is a minimum accepted signed
revision; a legacy string identifier must match exactly. This allows finalized
controller updates without accepting a rollback. The wallet still confirms exact
immutable quote amounts and fees. Accepted quotes do not silently adopt new prices.
The controller contract, update action and restart checks are in [PRICING.md](PRICING.md).
Compute and resource V2 quotes carry the same context and exact debit bindings.
Resource conversion separates `paymentPrincipal` from recipient fees and shows the
gross payment-asset debit; protocol burn fees already inside the work reserve are
not added again. Funding remains bound to the quote's originating network.

## Durable outcomes and browser recovery

Before sending a monetary request, the wallet persists its exact signed envelope
in the operator's per-ledger journal. A transport failure, unsigned HTTP error,
invalid signature, untrusted finality or mismatched context leaves that intent
unresolved. HTTP success/failure status alone is not a monetary outcome.

In service mode, a permanent signed rejection is authenticated and durably recorded
under the original Passport/request nonce. Exact retries cannot later turn that
same rejected request into a charge after balances or policies change. Invalid
authentication, conflicting nonces and infrastructure failures do not create a
signed claim that the original money operation failed. A concurrent previously
committed outcome takes precedence over a new negative result.

`wallet.operation` is a new signed query containing the original request ID and,
for definitive reconciliation, the unchanged original signed envelope. A committed
result may contain either the original success or its durable rejection. A signed
`not-found` observation is insufficient to discard an unexpired intent. A verified
`not-committed` result requires the original authenticated request to have expired.
Existing original outcomes and tombstones are retained; query processing must not
delete financial history to reclaim capacity.

New lookup query nonces use only the bounded transient replay cache. Lookups do not
persist identities or run expiry sweeps, but still enforce existing lineage and
device-revocation checks. Reading an existing outcome uses recovery capacity. A new
expired-original tombstone must pass ordinary capacity admission inside the same
SQL transaction; failure returns unsigned uncertainty and leaves recovery pending.
Historical durable query records remain readable and are never deleted by this rule.

Journal migration preserves unresolved V1 envelopes, uses the ledger identity for
V2 records, and does not resurrect resolved intents when endpoint URLs change.
Shared-ledger alias switches keep the same journal and original request network.
An upgraded ledger-bound wallet reconciles unresolved legacy V1 requests through a
fresh V2 `wallet.operation` carrying the unchanged original V1 envelope. It does not
automatically rebroadcast V1 or clear the journal from a directly returned V1 reply
that lacks the request-body binding. The original network context remains required.
Recovery record V3 retains the exact V2 journal key derivation and atomically
stores the settlement mode, service key and configured quorum trust beside the
intents. This anchor remains after the pending list becomes empty. Endpoint edits
are independent of authority; verified quorum checkpoint advancement retains its
existing private-vault path. An unproven key, mode or configured trust change
cannot contact the new authority using an old ledger's journal. Existing unbound
V2 records, including empty records that may have separate cross-ledger state,
remain unchanged and quarantined. Their local pending details stay inspectable.
If an established anchor disappears during a bound session, requests stop and
cached pending details remain inspectable; reads never recreate the missing anchor.
V1 import requires the explicitly named old service-key configuration to match
the selected service authority; incompatible journals remain preserved. Removing
or replacing journal data is never an authority-migration mechanism.
Cross-ledger secrets, operation journals and quorum checkpoints use the private
Operator Vault with durable write/readback checks. Missing vault access or failed
persistence prevents funding. A completed step is durably journalled before its
signed intent is removed.

## Swaps, bridges and finality

Cross-ledger swaps use reciprocal hashlocked escrows with asymmetric deadlines.
The initiator verifies fresh authenticated funded observations, exact ledger/asset/
amount/owner/recipient terms, receipts, hashlock and deadline margin on both ledgers
before revealing the persisted secret. Recovery queries each original operation;
it never replaces the swap with unrelated sequential transfers. Funded escrows
remain recoverable until claimed or refunded.

Backed bridges require explicit symmetric service-key policy pins on both ledgers.
The representation identifies its underlying asset and backing policy. Source
backing releases only against a verified destination burn or permanent rejection,
never because a timeout elapsed. Duplicate proofs cannot mint or release twice.
The current bridge protocol is service-mode only; quorum bridge configuration is
rejected. Quorum swaps use actual verified finality observations where enabled;
a service signature cannot masquerade as quorum proof.

The quorum HTTP envelope is `{body, finality}`. Its body format is
`particle-currency-quorum-result-v1`, binding ledger, original request ID/digest,
action, result and execution time. The dedicated Comet light verifier authenticates
the exact transaction and result inclusion; a service signature is not a substitute.
Nested receipts/reports retain private verified-object provenance in the browser
until their domain validation finishes. Checkpoints advance monotonically in the
private vault, bound to the original ledger/chain/genesis/trust pin; expired trust
does not fall back to an older pin.

Proof packets are bounded to 2 MiB, individual UTF-8 strings to 720,896 bytes
(704 KiB, enough for base64 of the 540,672-byte recovery envelope), and signed
ordinary commands/results to 256 KiB. The exact `wallet.operation` recovery envelope
has a separate 528 KiB cap so it can carry an independently bounded original signed
request and current authentication; this does not raise other command limits.
Unsigned `409 quorum-outcome-query-required` is only a
hint to submit a fresh signed `wallet.operation` for the original envelope. Finalized
`quorum-storage-capacity` with `retryable: true` remains unresolved and retains the
original intent; it is not a permanent rejection or a new payment authorization.

The current quorum execution profile supports wallet recovery and reporting,
transfers, exchange, swaps, identity updates and authorized pricing updates. It
rejects configurations enabling compute/hosting, PRS resources, issuance or bridges.
Those combinations require deterministic maintenance transitions, consensus-safe
challenge generation, and versioned finality validation for hosting authority and
remote bridge proofs before they can offer service-mode feature parity. They must
not be advertised as available quorum capabilities merely because a route exists.

## Conformance and qualification

Python conformance suites are in `tests/settlement/`: `test_ledger_identity.py`,
`test_network_aliases.py`, `test_authenticated_outcomes.py`,
`test_query_recovery.py`, `test_pricing_updates.py`, `test_cross_ledger.py`,
`test_cross_ledger_adversarial.py`, `test_quorum_executor.py`,
`test_quorum_capacity.py` and `test_quorum_abci.py`. Bounded in-memory executions
exercise real signatures, independent SQLite replicas, economic rollback,
controller authorization, alias recovery and deterministic capacity. Four replica
replay is not a four-process Comet consensus qualification.

Browser conformance sources are `tests/kernel/currency-service.html`,
`currency-networks.html` and `currency-cross-ledger.html` in the parent game
repository, plus `tests/resource-contribution.test.js` for compute/resource quote
bindings and fee disclosure. The cross-ledger suite includes the native Operator Vault persistence
path and explicit failure injections. These updated browser suites, fresh-target
dependency installation, live TURN, and four-process Comet qualification have not
yet been run for this change; their bounded jobs require shared storage admission.
