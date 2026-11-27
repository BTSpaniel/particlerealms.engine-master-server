# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Immutable ledger-scoped daily accounting without copying transaction history."""
from __future__ import annotations

import hashlib
import json

from .contracts import canonical, integer, require
from .supply import EPOCH_MS, REPORT_DOMAIN, sum_leaf, sum_levels, sum_proof

REPORT_FORMAT = "particle-supply-report-v2"


class NetworkReports:
    def __init__(self, service, supply):
        self.service, self.supply = service, supply

    def _volume(self, db, start, end):
        """Only actual recipient principal, never input size, change or self-consolidation."""
        values = {}
        rows = db.execute("""SELECT p.body FROM currency_preparations p JOIN currency_transactions t ON t.transaction_id=p.transaction_id
            WHERE t.kind='transfer' AND t.created_at>=? AND t.created_at<? ORDER BY t.sequence""", (start, end))
        for row in rows:
            plan = json.loads(row[0])
            if plan["owner"] != plan["recipientPassportId"]:
                principal = plan["outputs"][0]
                require(principal["owner"] == plan["recipientPassportId"] and principal["amount"] == plan["amount"],
                        "network-report-transfer-inconsistent", 503)
                asset = principal.get("asset", self.service.config.asset["id"])
                values[asset] = values.get(asset, 0) + int(plan["amount"])
        return values

    def _fees(self, db, start, end):
        values = {}
        for row in db.execute("""SELECT f.asset,f.amount FROM currency_fee_payments f
            JOIN currency_transactions t ON t.transaction_id=f.transaction_id
            WHERE t.created_at>=? AND t.created_at<? ORDER BY t.sequence,f.position""", (start, end)):
            values[row[0]] = values.get(row[0], 0) + row[1]
        return values

    def _fx(self, db, start, end):
        pairs = {}
        for row in db.execute("""SELECT q.body FROM prs_exchange_quotes q JOIN currency_transactions t ON t.transaction_id=q.transaction_id
            WHERE q.state='committed' AND t.created_at>=? AND t.created_at<? ORDER BY t.sequence,q.id""", (start, end)):
            quote = json.loads(row[0])
            pair = quote["sellAssetId"], quote["buyAssetId"]
            values = pairs.setdefault(pair, [0, 0, 0])
            values[0] += int(quote["sellAmount"]); values[1] += int(quote["buyAmount"]); values[2] += 1
        require(len(pairs) <= 128, "network-report-fx-limit", 503)
        return [{"base": {"issuerLedgerId": self.service.ledger_id, "assetId": source},
                 "quote": {"issuerLedgerId": self.service.ledger_id, "assetId": target},
                 "baseVolume": str(values[0]), "quoteVolume": str(values[1]), "trades": values[2]}
                for (source, target), values in sorted(pairs.items())]

    @staticmethod
    def _hash_record(hasher, value):
        encoded = canonical(value).encode("utf-8")
        hasher.update(len(encoded).to_bytes(8, "big")); hasher.update(encoded)

    def _checkpoint(self, db, end, assets):
        """Commit logical receipt bodies and balances, excluding random signatures and later events."""
        hasher = hashlib.sha256(b"particle-currency.checkpoint\0particle-currency-checkpoint-v1\0")
        self._hash_record(hasher, {"ledgerId": self.service.ledger_id, "periodEnd": end})
        height = 0
        for row in db.execute("SELECT sequence,transaction_id,receipt FROM currency_transactions WHERE created_at<? ORDER BY sequence", (end,)):
            receipt = json.loads(row["receipt"])["body"]
            require(receipt["transactionId"] == row["transaction_id"] and int(receipt["sequence"]) == row["sequence"], "network-report-receipt-inconsistent", 503)
            self._hash_record(hasher, {"receipt": receipt})
            height = row["sequence"]
        for row in db.execute("""SELECT f.transaction_id,f.position,f.asset,f.recipient,f.amount FROM currency_fee_payments f
            JOIN currency_transactions t ON t.transaction_id=f.transaction_id WHERE t.created_at<? ORDER BY t.sequence,f.position""", (end,)):
            self._hash_record(hasher, {"fee": {"transactionId": row[0], "position": row[1], "assetId": row[2], "recipientPassportId": row[3], "amount": str(row[4])}})
        for asset in sorted(assets, key=lambda value: (value["issuerLedgerId"], value["assetId"])):
            self._hash_record(hasher, {"asset": {key: asset[key] for key in ("issuerLedgerId", "assetId", "supply", "balanceRoot", "balanceTotal")}})
        return {"height": height, "stateRoot": "sha256:256:" + hasher.hexdigest()}

    def report(self, db, epoch, now):
        integer(epoch)
        require(epoch < now // EPOCH_MS, "supply-report-period-open", 409)
        first = db.execute("SELECT min(created_at) FROM currency_transactions").fetchone()[0]
        require(first is not None and first // EPOCH_MS <= epoch, "supply-report-unavailable", 404)
        previous = db.execute("SELECT body FROM currency_network_reports WHERE epoch=? AND version=2", (epoch,)).fetchone()
        if previous:
            return json.loads(previous[0])
        legacy, _ = self.supply.build(db, epoch, historical=True)
        start, end = epoch * EPOCH_MS, (epoch + 1) * EPOCH_MS
        volumes, fees = self._volume(db, start, end), self._fees(db, start, end)
        assets = [{**row, "issuerLedgerId": self.service.ledger_id, "volume": str(volumes.get(row["assetId"], 0)),
                   "fees": str(fees.get(row["assetId"], 0))} for row in legacy["body"]["assets"]]
        for asset in assets:
            record = db.execute("SELECT policy FROM currency_backed_assets WHERE id=?", (asset["assetId"],)).fetchone()
            if record:
                policy = json.loads(record[0])
                digest = hashlib.sha256(b"particle-currency.backing-set\0particle-currency-backing-set-v1\0")
                self._hash_record(digest, {"policy": policy, "periodEnd": end})
                for claim in db.execute("""SELECT c.body FROM currency_bridge_claims c
                    JOIN currency_transactions t ON t.transaction_id=c.transaction_id
                    WHERE c.bridge_id=? AND c.kind='mint' AND t.created_at<? ORDER BY c.event_id""", (policy["bridgeId"], end)):
                    self._hash_record(digest, json.loads(claim[0])["body"])
                # An accepted lock proof authenticates past funding. It does not
                # independently measure collateral at this reporting checkpoint.
                # Commit the complete local proof set without disclosing its
                # individual owners, transfers or signatures to the registry.
                asset["backing"] = {"underlying": {"issuerLedgerId": policy["backingLedgerId"], "assetId": policy["backingAssetId"]},
                    "locked": None, "represented": asset["supply"], "proofStatus": "unverified",
                    "commitments": ["sha256:256:" + digest.hexdigest()]}
        require(assets, "supply-report-unavailable", 404)
        body = {"format": REPORT_FORMAT, "networkId": self.service.config.network_id, "ledgerId": self.service.ledger_id,
                "epoch": epoch, "periodStart": start, "periodEnd": end, "checkpoint": self._checkpoint(db, end, assets),
                "assets": assets, "fx": self._fx(db, start, end)}
        signed = self.service._signed_record(body, REPORT_DOMAIN)
        db.execute("INSERT INTO currency_network_reports VALUES (?,2,?)", (epoch, canonical(signed)))
        return signed

    def balance_proof(self, db, payload, identity, now):
        epoch = integer(payload["epoch"]) if "epoch" in payload else now // EPOCH_MS - 1
        report = self.report(db, epoch, now)["body"]
        entry = next((asset for asset in report["assets"] if asset["assetId"] == payload["assetId"]), None)
        require(entry is not None, "asset-not-registered", 404)
        rows, _ = self.supply._balances(db, payload["assetId"], report["periodEnd"])
        tree = sum_levels([sum_leaf(holder, amount) for holder, amount in rows]) if rows else [[(hashlib.sha256(b"\x02").digest(), 0)]]
        require(tree[-1][0][0].hex() == entry["balanceRoot"] and str(tree[-1][0][1]) == entry["balanceTotal"], "network-report-history-inconsistent", 503)
        owner = identity["passportId"]
        index = next((position for position, row in enumerate(rows) if row[0] == owner), None)
        base = {"epoch": epoch, "ledgerId": self.service.ledger_id, "issuerLedgerId": self.service.ledger_id, "assetId": payload["assetId"], "owner": owner}
        if index is None:
            return {**base, "included": False, "amount": "0"}
        return {**base, "included": True, "amount": str(rows[index][1]), "index": index, "count": len(rows), "path": sum_proof(tree, index)}
