# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Finite funded order inventory, exact quotes and atomically conserved exchange."""
import json
from fractions import Fraction

from .contracts import canonical, content_id, digest_id, exact, integer, require, units, SettlementError
from .service_pricing import exchange_route_allowed


class ExchangeMarket:
    def __init__(self, service):
        self.service = service

    @property
    def policy(self):
        return (self.service.config.prs or {}).get("exchange", {})

    def enabled(self):
        require((self.service.config.prs or {}).get("exchangeEnabled") is True, "exchange-disabled", 403)

    def controller(self, db, owner):
        admission = db.execute("SELECT operator_id FROM currency_admissions WHERE passport_id=?", (owner,)).fetchone()
        if admission is not None:
            return ("operator", admission[0])
        configured = self.service.operators.get(owner)
        return ("operator", configured["operatorId"]) if configured else ("passport", owner)

    def guard_quote_rate(self, db, owner, reference, now):
        policy = self.service.config.policy.get("reservations")
        if policy is None:
            return
        if db.execute("SELECT 1 FROM currency_quote_attempts WHERE owner=? AND request_digest=?", (owner, reference)).fetchone():
            return
        # Retain the longest supported policy window, even if the current policy
        # uses a shorter window. Cancelling a quote never resets this allowance.
        db.execute("DELETE FROM currency_quote_attempts WHERE issued_at<=?", (now - 3600000,))
        start = now - policy["windowMs"]
        controller = self.controller(db, owner)
        if controller[0] == "operator":
            count = db.execute("SELECT count(*) FROM currency_quote_attempts q JOIN currency_admissions a ON a.passport_id=q.owner WHERE a.operator_id=? AND q.issued_at>?", (controller[1], start)).fetchone()[0]
        else:
            count = db.execute("SELECT count(*) FROM currency_quote_attempts WHERE owner=? AND issued_at>?", (owner, start)).fetchone()[0]
        require(count < policy["maximumQuotes"], "quote-rate-limit", 409)
        db.execute("INSERT INTO currency_quote_attempts VALUES (?,?,?)", (owner, reference, now))

    def open_count(self, db, table, owner, now):
        """Share reservation limits across known controllers, without sharing money."""
        require(table in ("prs_exchange_quotes", "prs_exchange_offers", "prs_resource_quotes", "currency_quotes"), "reservation-table-invalid", 503)
        active = "q.job_id IS NULL" if table == "currency_quotes" else "q.state='open'"
        admission = db.execute("SELECT operator_id FROM currency_admissions WHERE passport_id=?", (owner,)).fetchone()
        if admission is None:
            return db.execute(f"SELECT count(*) FROM {table} q WHERE q.owner=? AND {active} AND q.expires_at>?", (owner, now)).fetchone()[0]
        return db.execute(f"SELECT count(*) FROM {table} q JOIN currency_admissions a ON a.passport_id=q.owner WHERE a.operator_id=? AND {active} AND q.expires_at>?", (admission[0], now)).fetchone()[0]

    def require_quote_funds(self, db, owner, asset_id, amount, now):
        """Admit new reservations only against this Passport's unpromised balance.

        These are soft quote commitments, not escrow: existing quotes keep their
        execution rules and ordinary spending remains subject to the ledger.
        Linked resource conversions are counted by their exchange quote once.
        """
        reserved = 0
        for row in db.execute("SELECT body FROM prs_exchange_quotes WHERE owner=? AND state='open' AND expires_at>?", (owner, now)):
            quote = json.loads(row[0])
            if quote["sellAssetId"] == asset_id:
                reserved += units(quote["sellAmount"])
        for row in db.execute("SELECT body FROM prs_resource_quotes WHERE owner=? AND state='open' AND expires_at>?", (owner, now)):
            quote = json.loads(row[0])
            if "exchangeQuoteId" not in quote and "demandBudget" not in quote and quote["paymentAssetId"] == asset_id:
                reserved += units(quote["maximumCharge"])
        if asset_id == self.service.config.asset["id"]:
            for row in db.execute("SELECT body FROM currency_quotes WHERE owner=? AND job_id IS NULL AND expires_at>?", (owner, now)):
                quote = json.loads(row[0])
                if "demandBudget" not in quote:
                    reserved += units(quote["totalAmount"])
        self.service._select(db, owner, amount + reserved, asset_id)

    def _inventory(self, db, offer_id):
        return db.execute("SELECT * FROM currency_outputs WHERE escrow_job=? AND spent_by IS NULL", ("exchange:" + offer_id,)).fetchall()

    def available(self, db, offer_id):
        total = sum(row["amount"] for row in self._inventory(db, offer_id))
        reserved = db.execute("SELECT COALESCE(sum(r.amount),0) FROM prs_exchange_reservations r JOIN prs_exchange_quotes q ON q.id=r.quote_id WHERE r.offer_id=? AND q.state='open'", (offer_id,)).fetchone()[0]
        require(total >= reserved, "exchange-reservation-corrupt", 503)
        return total - reserved

    def public_offer(self, db, row):
        value = json.loads(row["body"])
        return {"offerId": row["id"], **{key: value[key] for key in ("owner", "sellAssetId", "buyAssetId", "sellAmount", "buyAmount", "expiresAt")},
                "remainingAmount": str(sum(item["amount"] for item in self._inventory(db, row["id"]))), "availableAmount": str(self.available(db, row["id"])), "state": row["state"]}

    def offer(self, db, payload, identity, reference, now):
        self.enabled()
        exact(payload, {"sellAssetId", "buyAssetId", "sellAmount", "buyAmount", "expiresAt"})
        sell = self.service.assets.get(db, payload["sellAssetId"])["id"]
        buy = self.service.assets.get(db, payload["buyAssetId"])["id"]
        require(sell != buy, "exchange-identical-assets")
        require(exchange_route_allowed(self.service.pricing, db, buy, sell), "exchange-route-unavailable", 403)
        amount = units(payload["sellAmount"]); units(payload["buyAmount"])
        require(now < integer(payload["expiresAt"]) <= now + self.policy["maximumOfferMs"], "exchange-offer-expiry")
        owner = identity["passportId"]
        require(self.open_count(db, "prs_exchange_offers", owner, now) < self.policy["maximumOpenOffers"], "exchange-offer-limit", 409)
        grant = identity.get("grant") or {}
        body = {**payload, "owner": owner, "identityHeadId": identity["headId"], "reference": reference, "grantId": grant.get("grantId"), "grantExpiresAt": grant.get("expiresAt")}
        offer_id = content_id(body, "particle-resource.exchange-offer", "particle-resource-exchange-offer-v1")
        inputs, change = self.service._select(db, owner, amount, sell)
        outputs = [{"owner": owner, "amount": str(amount), "asset": sell, "escrowJob": "exchange:" + offer_id}]
        if change:
            outputs.append({"owner": owner, "amount": str(change), "asset": sell, "escrowJob": None})
        receipt = self.service._commit(db, "exchange.offer", inputs, outputs, offer_id, now)
        db.execute("INSERT INTO prs_exchange_offers VALUES (?,?,'open',?,?,?)", (offer_id, owner, payload["expiresAt"], canonical(body), receipt["body"]["transactionId"]))
        row = db.execute("SELECT * FROM prs_exchange_offers WHERE id=?", (offer_id,)).fetchone()
        return {"offerId": offer_id, "offer": self.public_offer(db, row), "receipt": receipt}

    def _match(self, db, owner, source, destination, amount, now):
        candidates = []
        requester_operator = self.controller(db, owner)
        for row in db.execute("SELECT o.*,a.operator_id AS known_operator_id FROM prs_exchange_offers o LEFT JOIN currency_admissions a ON a.passport_id=o.owner WHERE o.state='open' AND o.expires_at>? AND o.owner<>?", (now, owner)):
            # Moving inventory between one's own Passports is not independent
            # market liquidity. Ordinary explicit transfers remain available.
            provider_operator = ("operator", row["known_operator_id"]) if row["known_operator_id"] is not None else self.controller(db, row["owner"])
            if provider_operator == requester_operator:
                continue
            value = json.loads(row["body"])
            if value["sellAssetId"] == destination and value["buyAssetId"] == source and self.service._consent_record_current(db, row["owner"], value, now):
                available = self.available(db, row["id"])
                if available:
                    candidates.append((Fraction(units(value["buyAmount"]), units(value["sellAmount"])), row["id"], row, value, available))
        candidates.sort(key=lambda entry: (entry[0], entry[1]))
        remaining, cost, legs = amount, 0, []
        for _, offer_id, row, value, available in candidates[:16]:
            take = min(remaining, available)
            charge = (take * units(value["buyAmount"]) + units(value["sellAmount"]) - 1) // units(value["sellAmount"])
            require(0 < charge <= 2**63 - 1, "exchange-charge-overflow")
            legs.append({"offerId": offer_id, "owner": row["owner"], "sellAssetId": destination, "buyAssetId": source, "sellAmount": str(take), "buyAmount": str(charge), "expiresAt": row["expires_at"]})
            remaining -= take; cost += charge
            require(cost <= 2**63 - 1, "exchange-charge-overflow")
            if not remaining:
                return cost, legs
        raise SettlementError("exchange-liquidity-unavailable", 409)

    def quote(self, db, payload, identity, reference, now, purpose="exchange", expires_at=None):
        self.enabled()
        exact(payload, {"sellAssetId", "buyAssetId", "buyAmount", "maximumSellAmount"})
        source = self.service.assets.get(db, payload["sellAssetId"])["id"]
        destination = self.service.assets.get(db, payload["buyAssetId"])["id"]
        require(source != destination, "exchange-identical-assets")
        require(exchange_route_allowed(self.service.pricing, db, source, destination), "exchange-route-unavailable", 403)
        owner, wanted, maximum = identity["passportId"], units(payload["buyAmount"]), units(payload["maximumSellAmount"])
        if purpose == "exchange":
            self.guard_quote_rate(db, owner, reference, now)
        require(self.open_count(db, "prs_exchange_quotes", owner, now) < self.policy["maximumOpenOffers"], "exchange-quote-limit", 409)
        choices = []
        try:
            choices.append(self._match(db, owner, source, destination, wanted, now))
        except SettlementError as error:
            if error.code != "exchange-liquidity-unavailable":
                raise
        native = self.service.config.asset["id"]
        if (source != native and destination != native
                and exchange_route_allowed(self.service.pricing, db, source, native)
                and exchange_route_allowed(self.service.pricing, db, native, destination)):
            try:
                intermediate, second = self._match(db, owner, native, destination, wanted, now)
                cost, first = self._match(db, owner, source, native, intermediate, now)
                choices.append((cost, first + second))
            except SettlementError as error:
                if error.code != "exchange-liquidity-unavailable":
                    raise
        require(choices, "exchange-liquidity-unavailable", 409)
        cost, legs = min(choices, key=lambda item: (item[0], len(item[1]), canonical(item[1])))
        require(cost <= maximum, "exchange-price-exceeds-limit", 409)
        self.require_quote_funds(db, owner, source, cost, now)
        expiry = min([now + self.policy["quoteTtlMs"], *[item["expiresAt"] for item in legs], expires_at or now + self.policy["quoteTtlMs"]])
        body = {"format": "particle-resource-exchange-quote-v1", "owner": owner, "identityHeadId": identity["headId"], "purpose": purpose,
                "sellAssetId": source, "buyAssetId": destination, "sellAmount": str(cost), "buyAmount": str(wanted),
                "maximumSellAmount": str(maximum), "expiresAt": expiry, "legs": legs, "fees": [], "reference": reference}
        pricing = self.service.pricing.quote(db, "exchange", source, cost)
        modern = self.service.request_version == "particle-currency-request-v2"
        if modern:
            body.update(pricing)
            body["format"] = "particle-resource-exchange-quote-v2"
            source_debit = next(item for item in pricing["maximumDebit"] if item["asset"]["assetId"] == source)
            require(units(source_debit["amount"]) <= maximum, "exchange-maximum-debit-exceeded", 409)
            for debit in pricing["maximumDebit"]:
                self.service._select(db, owner, units(debit["amount"]), debit["asset"]["assetId"])
        quote_id = content_id(body, "particle-resource.exchange-quote", body["format"])
        db.execute("INSERT INTO prs_exchange_quotes VALUES (?,?,'open',?,?,NULL)", (quote_id, owner, expiry, canonical(body)))
        for leg in legs:
            db.execute("INSERT INTO prs_exchange_reservations VALUES (?,?,?)", (quote_id, leg["offerId"], units(leg["sellAmount"])))
        return {"quoteId": quote_id, **{key: body[key] for key in ("sellAssetId", "buyAssetId", "sellAmount", "buyAmount", "expiresAt", "legs", "fees")}, **(pricing if modern else {})}

    def _quote(self, db, quote_id, identity):
        digest_id(quote_id)
        row = db.execute("SELECT * FROM prs_exchange_quotes WHERE id=?", (quote_id,)).fetchone()
        require(row is not None and row["owner"] == identity["passportId"], "exchange-quote-not-authorized", 403)
        return row, json.loads(row["body"])

    def execute(self, db, quote_id, identity, now, purpose="exchange", escrow_job=None):
        row, quote = self._quote(db, quote_id, identity)
        require(quote.get("networkId", self.service.config.network_id) == self.service.request_network
                and quote.get("ledgerId", self.service.ledger_id) == self.service.ledger_id, "exchange-network-mismatch", 403)
        require(quote["purpose"] == purpose, "exchange-purpose-mismatch", 403)
        if row["state"] == "committed":
            return self.service._receipt(db, row["transaction_id"])
        self.enabled()
        require(row["state"] == "open" and now < row["expires_at"] and quote["identityHeadId"] == identity["headId"], "exchange-quote-closed", 409)
        owner = identity["passportId"]
        requester_operator = self.controller(db, owner)
        inputs, outputs = [], []
        debits = quote.get("maximumDebit", [{"asset": {"assetId": quote["sellAssetId"]}, "amount": quote["sellAmount"]}])
        for debit in debits:
            debit_asset = debit["asset"]["assetId"]
            selected, change = self.service._select(db, owner, units(debit["amount"]), debit_asset)
            inputs.extend(selected)
            if change:
                outputs.append({"owner": owner, "amount": str(change), "asset": debit_asset, "escrowJob": None})
        outputs.extend({"owner": fee["recipientPassportId"], "amount": fee["amount"],
                        "asset": fee["asset"]["assetId"], "escrowJob": None} for fee in quote.get("fees", []))
        for leg in quote["legs"]:
            offer = db.execute("SELECT * FROM prs_exchange_offers WHERE id=?", (leg["offerId"],)).fetchone()
            require(offer is not None and offer["state"] == "open" and now < offer["expires_at"], "exchange-offer-closed", 409)
            require(self.controller(db, offer["owner"]) != requester_operator, "exchange-controller-conflict", 409)
            require(self.service._consent_record_current(db, offer["owner"], json.loads(offer["body"]), now), "exchange-offer-authority-changed", 409)
            inventory = self._inventory(db, leg["offerId"])
            amount = sum(item["amount"] for item in inventory)
            reserved = db.execute("SELECT amount FROM prs_exchange_reservations WHERE quote_id=? AND offer_id=?", (quote_id, leg["offerId"])).fetchone()
            require(reserved is not None and reserved[0] == units(leg["sellAmount"]) and amount >= reserved[0], "exchange-inventory-not-reserved", 409)
            inputs.extend(item["output_id"] for item in inventory)
            remaining = amount - reserved[0]
            if remaining:
                outputs.append({"owner": offer["owner"], "amount": str(remaining), "asset": leg["sellAssetId"], "escrowJob": "exchange:" + leg["offerId"]})
            outputs.append({"owner": offer["owner"], "amount": leg["buyAmount"], "asset": leg["buyAssetId"], "escrowJob": None})
            if not remaining:
                db.execute("UPDATE prs_exchange_offers SET state='filled' WHERE id=?", (leg["offerId"],))
        outputs.append({"owner": owner, "amount": quote["buyAmount"], "asset": quote["buyAssetId"], "escrowJob": escrow_job})
        receipt = self.service._commit(db, "exchange.submit" if escrow_job is None else "resources.fund", inputs, outputs, quote_id, now)
        self.service.pricing.record(db, receipt["body"]["transactionId"], quote.get("fees", []))
        db.execute("UPDATE prs_exchange_quotes SET state='committed',transaction_id=? WHERE id=?", (receipt["body"]["transactionId"], quote_id))
        db.execute("DELETE FROM prs_exchange_reservations WHERE quote_id=?", (quote_id,))
        return receipt

    def submit(self, db, payload, identity, reference, now):
        exact(payload, {"quoteId"})
        receipt = self.execute(db, payload["quoteId"], identity, now)
        return {"quoteId": payload["quoteId"], "transactionId": receipt["body"]["transactionId"], "receipt": receipt}

    def status(self, db, payload, identity, reference, now):
        exact(payload, {"quoteId"})
        row, quote = self._quote(db, payload["quoteId"], identity)
        result = {"quote": {"quoteId": row["id"], **quote}, "state": row["state"]}
        if row["transaction_id"]:
            result["receipt"] = self.service._receipt(db, row["transaction_id"])
        return result

    def cancel_quote(self, db, quote_id):
        db.execute("UPDATE prs_exchange_quotes SET state='cancelled' WHERE id=? AND state='open'", (quote_id,))
        db.execute("DELETE FROM prs_exchange_reservations WHERE quote_id=?", (quote_id,))

    def _release_offer(self, db, row, now):
        require(db.execute("SELECT 1 FROM prs_exchange_reservations WHERE offer_id=?", (row["id"],)).fetchone() is None, "exchange-offer-reserved", 409)
        inventory = self._inventory(db, row["id"])
        receipt = None
        if inventory:
            receipt = self.service._commit(db, "exchange.cancel", [item["output_id"] for item in inventory],
                [{"owner": row["owner"], "amount": str(sum(item["amount"] for item in inventory)), "asset": inventory[0]["asset"], "escrowJob": None}], row["id"], now)
        db.execute("UPDATE prs_exchange_offers SET state='cancelled' WHERE id=?", (row["id"],))
        return {"state": "cancelled", **({"receipt": receipt} if receipt else {})}

    def cancel(self, db, payload, identity, reference, now):
        require(type(payload) is dict and set(payload) in ({"quoteId"}, {"offerId"}), "exchange-cancel-shape")
        if "quoteId" in payload:
            row, _ = self._quote(db, payload["quoteId"], identity)
            if row["state"] == "committed":
                return {"state": "committed", "receipt": self.service._receipt(db, row["transaction_id"])}
            self.cancel_quote(db, row["id"])
            return {"state": "cancelled"}
        digest_id(payload["offerId"])
        row = db.execute("SELECT * FROM prs_exchange_offers WHERE id=?", (payload["offerId"],)).fetchone()
        require(row is not None and row["owner"] == identity["passportId"], "exchange-offer-not-authorized", 403)
        if row["state"] != "open":
            return {"state": row["state"]}
        return self._release_offer(db, row, now)

    def expire(self, db, now):
        db.execute("UPDATE prs_exchange_quotes SET state='expired' WHERE state='open' AND expires_at<=?", (now,))
        db.execute("DELETE FROM prs_exchange_reservations WHERE quote_id IN (SELECT id FROM prs_exchange_quotes WHERE state<>'open')")
        for row in db.execute("SELECT * FROM prs_exchange_offers WHERE state='open' AND expires_at<=? ORDER BY expires_at LIMIT 128", (now,)).fetchall():
            self._release_offer(db, row, now)
