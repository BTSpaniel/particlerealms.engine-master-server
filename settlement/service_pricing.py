# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Network prices reuse ledger settlement, admission and physical capacity rules."""
from .contracts import exact, identifier, require, units


def validate_service_prices(policy):
    for field, key, amounts, limit in (
        ("computePrices", "mode", ("workerAmount", "verifierAmount"), 64),
        ("resourcePrices", "resourceClassId", ("minimumUnitPrice", "maximumUnitPrice"), 64),
    ):
        rows = policy.get(field, [])
        require(type(rows) is list and len(rows) <= limit, "service-prices-invalid")
        seen = set()
        for row in rows:
            exact(row, {key, *amounts})
            identifier(row[key])
            require(row[key] not in seen, "service-price-duplicate")
            seen.add(row[key])
            for amount in amounts:
                units(row[amount])
            if field == "resourcePrices":
                require(units(row[amounts[0]]) <= units(row[amounts[1]]), "resource-price-range")
    if "exchangeRoutes" in policy:
        routes = policy["exchangeRoutes"]
        require(type(routes) is list and len(routes) <= 128, "exchange-routes-invalid")
        seen = set()
        for route in routes:
            exact(route, {"sellAssetId", "buyAssetId"})
            pair = identifier(route["sellAssetId"]), identifier(route["buyAssetId"])
            require(pair[0] != pair[1] and pair not in seen, "exchange-route-invalid")
            seen.add(pair)


def validate_service_references(service, db, policy):
    for row in policy.get("computePrices", []):
        require(row["mode"] in service.config.policy["modes"], "pricing-compute-mode-unknown")
    classes = {row["id"] for row in (service.config.prs or {}).get("classes", [])}
    for row in policy.get("resourcePrices", []):
        require(row["resourceClassId"] in classes, "pricing-resource-class-unknown")
    for route in policy.get("exchangeRoutes", []):
        service.assets.get(db, route["sellAssetId"])
        service.assets.get(db, route["buyAssetId"])


def compute_price(pricing, db, mode):
    price = dict(pricing.service.config.policy["modes"][mode])
    override = next((row for row in pricing.latest(db).get("computePrices", []) if row["mode"] == mode), None)
    if override:
        require(pricing.service.request_version == "particle-currency-request-v2", "currency-protocol-upgrade-required", 426)
        price.update({key: override[key] for key in ("workerAmount", "verifierAmount")})
    return price


def resource_profile(pricing, db, profile):
    override = next((row for row in pricing.latest(db).get("resourcePrices", []) if row["resourceClassId"] == profile["id"]), None)
    if override:
        require(pricing.service.request_version == "particle-currency-request-v2", "currency-protocol-upgrade-required", 426)
        return {**profile, **{key: override[key] for key in ("minimumUnitPrice", "maximumUnitPrice")}}
    return profile


def exchange_route_allowed(pricing, db, source, destination):
    routes = pricing.latest(db).get("exchangeRoutes")
    return routes is None or {"sellAssetId": source, "buyAssetId": destination} in routes


def service_quote_binding(pricing, db, asset, total):
    if pricing.service.request_version != "particle-currency-request-v2":
        return {}
    return pricing.quote(db, "service", asset, total)


def require_service_quote_scope(service, terms):
    if "ledgerId" in terms:
        require(service.request_version == "particle-currency-request-v2" and terms["ledgerId"] == service.ledger_id
                and terms["networkId"] == service.request_network, "service-quote-network-mismatch", 403)
    else:
        # Historical quotes predate alias support and belong to the primary.
        require(service.request_network == service.config.network_id, "service-quote-network-mismatch", 403)


def offer_matches_network(service, offer):
    return offer.get("networkId", service.config.network_id) == service.request_network
