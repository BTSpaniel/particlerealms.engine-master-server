# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Versioned, disclosed fees. Accepted funded terms never depend on later policy."""
import json
from .contracts import canonical, content_id, digest_id, exact, identifier, integer, passport_id, require, units, SettlementError


def validate_pricing(policy):
    if policy is None:
        return
    exact(policy, {"revision", "fees"}, {"computePrices", "resourcePrices", "exchangeRoutes"})
    from .service_pricing import validate_service_prices
    validate_service_prices(policy)
    integer(policy["revision"], 1)
    require(type(policy["fees"]) is list and len(policy["fees"]) <= 8, "pricing-fees-invalid")
    seen = set()
    for fee in policy["fees"]:
        exact(fee, {"action", "assetId", "recipientPassportId", "fixedAmount", "rateBps"})
        require(fee["action"] in {"transfer", "exchange"}, "pricing-action-invalid")
        identifier(fee["assetId"]); passport_id(fee["recipientPassportId"])
        units(fee["fixedAmount"], allow_zero=True); integer(fee["rateBps"], 0, 10000)
        key = fee["action"], fee["assetId"], fee["recipientPassportId"]
        require(key not in seen, "pricing-fee-duplicate")
        seen.add(key)


class NetworkPricing:
    def __init__(self, service):
        self.service = service
        self.policies = service.config.network_pricing_policies
        for policy in self.policies.values():
            validate_pricing(policy)

    def latest(self, db, network=None):
        network = self.service.request_network if network is None else network
        require(network in self.policies, "network-policy-retired", 403)
        row = db.execute("SELECT body,digest,revision FROM currency_network_pricing_policy WHERE network_id=? ORDER BY revision DESC LIMIT 1", (network,)).fetchone()
        require(row is not None, "pricing-policy-uninitialized", 503)
        try:
            policy = json.loads(row[0])
            validate_pricing(policy)
            require(policy["revision"] == row[2] and content_id(policy, "particle-currency.pricing", "particle-currency-pricing-v1") == row[1], "pricing-policy-corrupt", 503)
            return policy
        except (ValueError, TypeError, KeyError) as error:
            raise SettlementError("pricing-policy-corrupt", 503) from error

    def initialize(self, db):
        # Preserve the original primary network's history without rewriting migration 0011.
        db.execute("INSERT OR IGNORE INTO currency_network_pricing_policy SELECT ?,revision,digest,body FROM currency_pricing_policy",
                   (self.service.config.network_id,))
        for network, policy in sorted(self.policies.items()):
            from .service_pricing import validate_service_references
            validate_service_references(self.service, db, policy)
            digest = content_id(policy, "particle-currency.pricing", "particle-currency-pricing-v1")
            existing = db.execute("SELECT digest FROM currency_network_pricing_policy WHERE network_id=? AND revision=?", (network, policy["revision"])).fetchone()
            maximum = db.execute("SELECT COALESCE(MAX(revision),0) FROM currency_network_pricing_policy WHERE network_id=?", (network,)).fetchone()[0]
            require(existing is None or existing[0] == digest, "pricing-policy-revision-conflict", 503)
            if policy["revision"] < maximum:
                marker = db.execute("SELECT value FROM currency_meta WHERE key=?", ("pricing-finalized:" + network,)).fetchone()
                proof = json.loads(marker[0]) if marker else None
                if proof is not None:
                    exact(proof, {"networkId", "revision", "digest", "controllerPassportId", "requestDigest"})
                    integer(proof["revision"], 1); digest_id(proof["digest"]); digest_id(proof["requestDigest"]); passport_id(proof["controllerPassportId"])
                head_policy = self.latest(db, network)
                head_digest = content_id(head_policy, "particle-currency.pricing", "particle-currency-pricing-v1")
                require(existing is not None and proof is not None and type(proof) is dict
                    and proof.get("networkId") == network and proof.get("revision") == maximum and proof.get("digest") == head_digest,
                    "pricing-policy-rollback", 503)
            if existing is None:
                db.execute("INSERT INTO currency_network_pricing_policy VALUES (?,?,?,?)", (network, policy["revision"], digest, canonical(policy)))
            db.execute("INSERT OR IGNORE INTO currency_network_alias_history VALUES (?)", (network,))

    def current(self, db, payload, identity, reference, now):
        exact(payload, set())
        require(self.service.request_version == "particle-currency-request-v2", "currency-protocol-upgrade-required", 426)
        policy = self.latest(db)
        return {"networkId": self.service.request_network, "ledgerId": self.service.ledger_id,
            "policyRevision": policy["revision"], "policy": policy,
            "policyId": content_id(policy, "particle-currency.pricing", "particle-currency-pricing-v1")}

    def update(self, db, payload, identity, reference, now):
        exact(payload, {"expectedRevision", "policy"})
        require(self.service.request_version == "particle-currency-request-v2", "currency-protocol-upgrade-required", 426)
        network = self.service.request_network
        controllers = self.service.config.network_pricing_controllers.get(network, ())
        require(identity.get("grant") is None and identity["passportId"] in controllers, "pricing-controller-required", 403)
        policy = payload["policy"]
        require(type(policy) is dict, "network-pricing-policy-required")
        validate_pricing(policy)
        from .service_pricing import validate_service_references
        validate_service_references(self.service, db, policy)
        integer(payload["expectedRevision"], 1)
        previous = self.latest(db, network)
        require(payload["expectedRevision"] == previous["revision"] and policy["revision"] == previous["revision"] + 1,
            "pricing-policy-revision-conflict", 409)
        for fee in policy["fees"]:
            self.service.assets.get(db, fee["assetId"])
        digest = content_id(policy, "particle-currency.pricing", "particle-currency-pricing-v1")
        db.execute("INSERT INTO currency_network_pricing_policy VALUES (?,?,?,?)", (network, policy["revision"], digest, canonical(policy)))
        marker = {"networkId": network, "revision": policy["revision"], "digest": digest,
            "controllerPassportId": identity["passportId"], "requestDigest": reference}
        db.execute("INSERT INTO currency_meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            ("pricing-finalized:" + network, canonical(marker)))
        return {**self.current(db, {}, identity, reference, now), "updatedByPassportId": identity["passportId"]}

    def quote(self, db, action, principal_asset, principal):
        policy = self.latest(db)
        rows = [row for row in policy["fees"] if row["action"] == action]
        require(not rows or self.service.request_version == "particle-currency-request-v2", "currency-protocol-upgrade-required", 426)
        fees = []
        for row in rows:
            asset = self.service.assets.get(db, row["assetId"])["id"]
            require(asset == principal_asset or row["rateBps"] == 0, "cross-asset-percentage-fee-invalid", 503)
            amount = units(row["fixedAmount"], allow_zero=True) + (principal * row["rateBps"] + 9999) // 10000
            if amount:
                units(str(amount))
                fees.append({"asset": {"issuerLedgerId": self.service.ledger_id, "assetId": asset},
                    "recipientPassportId": row["recipientPassportId"], "amount": str(amount)})
        debit = {principal_asset: principal}
        for fee in fees:
            asset = fee["asset"]["assetId"]
            debit[asset] = debit.get(asset, 0) + units(fee["amount"])
            units(str(debit[asset]))
        return {"networkId": self.service.request_network, "ledgerId": self.service.ledger_id, "policyRevision": policy["revision"], "fees": fees,
            "maximumDebit": [{"asset": {"issuerLedgerId": self.service.ledger_id, "assetId": asset}, "amount": str(amount)}
                             for asset, amount in sorted(debit.items())]}

    def record(self, db, transaction_id, fees):
        for index, fee in enumerate(fees):
            db.execute("INSERT INTO currency_fee_payments VALUES (?,?,?,?,?)", (transaction_id, index,
                fee["asset"]["assetId"], fee["recipientPassportId"], units(fee["amount"])))
