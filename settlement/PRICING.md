# Network pricing controllers

Prices are per approved network context on a ledger. Shared-ledger network aliases
share balances and assets, but their fee policies and controller lists are distinct.

`pricingControllers` is an optional configuration array. Its default is `[]`, which
authorizes nobody. Each entry has exactly `networkId` and `passportIds`; the latter
is a list of existing controller Passport IDs. Only explicitly approved network
contexts may appear, with at most 64 entries and 16 distinct Passports per entry.
Being a treasury owner, validator, admitted operator, network member or registry
publisher does not grant price administration. Device grants cannot administer
pricing; a listed controller must sign with its current direct Passport authority.

Both endpoints accept the existing signed `particle-currency-request-v2` envelope.
Its `networkId` and `ledgerId` select the policy and authority boundary.

| Endpoint | Action | Payload |
| --- | --- | --- |
| `POST /api/currency/v1/network/pricing` | `network.pricing.current` | `{}` |
| `POST /api/currency/v1/network/pricing/update` | `network.pricing.update` | `expectedRevision` and `policy` |

The update policy requires `revision` and `fees`, using the existing fee schema.
It may also contain `computePrices`, `resourcePrices` and `exchangeRoutes`, as
specified below. Omitted optional fields retain the ledger's existing defaults.
The expected revision must equal the latest committed revision, and the new
revision must be exactly one greater. For example, a network currently at revision
1 can remove all fees with this payload inside its signed V2 request:

```json
{"expectedRevision":1,"policy":{"revision":2,"fees":[]}}
```

An update neither creates money nor changes network membership or controller
authority. Fee recipients and asset IDs remain explicit; every fee asset must
already exist. The current-policy response includes `networkId`, `ledgerId`,
`policyRevision`, `policy` and `policyId`. An update also returns the authenticated
`updatedByPassportId`. The signed request and response are durably recorded for
recovery and audit. Retry the exact original signed request after a lost response,
or use `wallet.operation` with that original request to determine its outcome.

Service mode commits updates in the ledger transaction. Quorum mode admits the
same action only through finalized consensus; controller lists are part of its
immutable execution configuration. Changing a live quorum's configuration file
does not authorize a price update or a controller-membership change. Submit the
signed pricing action to change prices. Controller membership changes require a
separate supported consensus upgrade, which this action does not implement.

Quotes read the latest committed database policy. An accepted quote retains its
original exact fees and maximum debits when a later policy changes. Submissions
remain bound to the network and ledger that issued the quote. Retired aliases
cannot issue new quotes or update/read current pricing; their existing signed
monetary outcomes remain recoverable through the established retired-alias path.

On restart, an unchanged historical configuration seed is accepted only if its
stored digest matches and an authenticated update marker matches the actual latest
policy head. The service continues using that latest head. An unknown older seed,
altered historical policy, absent marker or mismatched head fails startup rather
than reverting committed prices. Configuration-based service updates retain their
existing monotonic revision checks. Policy history remains subject to the ledger
and aggregate storage limits.

## Service prices and exchange routes

The same finalized network policy can override service prices without changing
ledger genesis, asset supply, verification, admission or shared capacity rules:

| Optional field | Exact entry fields | Bound and meaning |
| --- | --- | --- |
| `computePrices` | `mode`, `workerAmount`, `verifierAmount` | At most 64 distinct configured modes; positive base-unit amounts replace the mode's pay for new quotes. |
| `resourcePrices` | `resourceClassId`, `minimumUnitPrice`, `maximumUnitPrice` | At most 64 distinct configured classes; positive ordered bounds apply to offers and selection for new quotes. |
| `exchangeRoutes` | `sellAssetId`, `buyAssetId` | At most 128 distinct directed registered-asset pairs; omission preserves existing routes, `[]` disables new exchange offers/quotes for this network. |

For a conversion through the native asset, both intermediate legs and the
end-to-end pair must be allowed. This applies to resource-payment conversions as
well as explicit exchanges. Existing accepted conversion quotes keep their
reserved terms when the route list changes. Exchange inventory remains shared
within the ledger, and never crosses issuer ledgers automatically.

Resource offers made with V2 requests belong to their originating network.
Historical unscoped offers belong to the primary network. Price history is scoped
by network and admitted operator; offer count, qualification, reservations and
physical capacity still aggregate across every alias. Creating network aliases
cannot multiply a provider's actual capacity. A price update affects new offers
and quotes; it does not rewrite an already-issued or funded service contract.

V2 compute and resource quote results include `networkId`, `ledgerId`,
`policyRevision`, `fees` and `maximumDebit`, covered by the signed response and
the stored quote identifier. Each debit asset has exact `issuerLedgerId` and
`assetId` fields. Funding checks the original network and ledger before either a
new spend or an already-funded quote lookup. Historical unscoped service quotes
remain primary-network contracts. V1 output stays unchanged when no service price
override applies; a V1 caller encountering a service override must upgrade to V2.

Compute `totalAmount` is the native-asset escrow principal and equals
`maximumCharge`. Resource `paymentPrincipal` is the source-asset amount before
conversion recipient fees; `maximumCharge` is its gross source-asset debit.
Resource `maximumDebit` additionally discloses any fee payable in another asset,
and copies the internal accepted exchange quote exactly. Direct resource payment
has `paymentPrincipal == maximumCharge == totalAmount` and no recipient fees.

The existing `feeAmount`, when present, is the issuance protocol's burn amount
already included in settlement `totalAmount`. It is returned on refund and burned
on verified settlement. It is separate from recipient fees and is not added a
second time to maximum debit. This extension does not introduce custom recipient
fees for compute/resources or change issuance policy; recipient fees remain the
existing transfer/exchange policy actions.

`tests/settlement/test_network_service_prices.py` exercises signed V2 requests,
network isolation, old-quote preservation, multi-asset conversion fees and route
leg enforcement using in-memory SQLite. It does not qualify live storage or a
real browser; those remain separate integration gates.
