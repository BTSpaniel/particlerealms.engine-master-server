# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Signed daily money reports, reproducible from the ledger by anyone.

For each currency a report states how much exists, where it sits, how much
was created and removed in the period, and who took part. Every balance at
the end of the period is a leaf of a Merkle sum tree: each node commits to
its children's hashes and their summed amounts, so the root fixes the total.
Any Passport can fetch the path from its own balance to the published root
and check that it is counted, without seeing anyone else's balance.
"""
import hashlib
import json
import re

from .contracts import canonical, integer, require

REPORT_FORMAT = "particle-supply-report-v1"
REPORT_DOMAIN = "particle-currency.supply-report.signature"
EPOCH_MS = 86400000
TOP_HOLDERS = 10


def sum_leaf(owner, amount):
    return hashlib.sha256(b"\x00" + canonical({"owner": owner, "amount": str(amount)}).encode("utf-8")).digest(), amount


def sum_parent(left, right):
    total = left[1] + right[1]
    digest = hashlib.sha256(b"\x01" + left[0] + left[1].to_bytes(8, "big") + right[0] + right[1].to_bytes(8, "big")).digest()
    return digest, total


def sum_levels(leaves):
    """Levels from leaves to root; a node without a sibling moves up unchanged."""
    built = [list(leaves)]
    while len(built[-1]) > 1:
        below = built[-1]
        built.append([sum_parent(below[i], below[i + 1]) if i + 1 < len(below) else below[i] for i in range(0, len(below), 2)])
    return built


def sum_proof(levels, index):
    path = []
    for level in levels[:-1]:
        sibling = index ^ 1
        if sibling < len(level):
            path.append({"hash": level[sibling][0].hex(), "sum": str(level[sibling][1])})
        index //= 2
    return path


def verify_sum_proof(root_hex, total, count, index, owner, amount, path):
    """True when (owner, amount) is leaf `index` of `count` under a root that sums to `total`."""
    if type(path) is not list or len(path) > 64 or not (type(index) is int and 0 <= index < count):
        return False
    node, position, width, used = sum_leaf(owner, amount), index, count, 0
    while width > 1:
        if position % 2 == 1 or position + 1 < width:
            if used == len(path):
                return False
            item = path[used]
            used += 1
            if type(item) is not dict or not re.fullmatch(r"[0-9a-f]{64}", str(item.get("hash"))) or not re.fullmatch(r"0|[1-9][0-9]{0,18}", str(item.get("sum"))):
                return False
            sibling = (bytes.fromhex(item["hash"]), int(item["sum"]))
            node = sum_parent(sibling, node) if position % 2 == 1 else sum_parent(node, sibling)
        position //= 2
        width = (width + 1) // 2
    return used == len(path) and node[0].hex() == root_hex and node[1] == total


def epoch_of(now):
    return now // EPOCH_MS


class SupplyReports:
    def __init__(self, service):
        self.service = service
        from .network_reporting import NetworkReports
        self.network = NetworkReports(service, self)

    def _balances(self, db, asset_id, end):
        """Every owner's balance at `end`: outputs created by then and not yet spent by then."""
        rows = db.execute("""SELECT o.owner, sum(o.amount) FROM currency_outputs o
            JOIN currency_transactions c ON c.transaction_id=o.transaction_id
            LEFT JOIN currency_transactions s ON s.transaction_id=o.spent_by
            WHERE o.asset=? AND c.created_at<? AND (o.spent_by IS NULL OR s.created_at>=?)
            GROUP BY o.owner ORDER BY o.owner""", (asset_id, end, end)).fetchall()
        reserved = db.execute("""SELECT COALESCE(sum(o.amount),0) FROM currency_outputs o
            JOIN currency_transactions c ON c.transaction_id=o.transaction_id
            LEFT JOIN currency_transactions s ON s.transaction_id=o.spent_by
            WHERE o.asset=? AND o.escrow_job IS NOT NULL AND c.created_at<? AND (o.spent_by IS NULL OR s.created_at>=?)""", (asset_id, end, end)).fetchone()[0]
        return [(row[0], row[1]) for row in rows if row[1] > 0], reserved

    def _flows(self, db, asset_id, start, end):
        """Money created and removed: the difference between a transaction's outputs and inputs."""
        created = removed = transactions = 0
        for (transaction_id,) in db.execute("SELECT transaction_id FROM currency_transactions WHERE created_at>=? AND created_at<?", (start, end)):
            produced = db.execute("SELECT COALESCE(sum(amount),0) FROM currency_outputs WHERE transaction_id=? AND asset=?", (transaction_id, asset_id)).fetchone()[0]
            consumed = db.execute("SELECT COALESCE(sum(amount),0) FROM currency_outputs WHERE spent_by=? AND asset=?", (transaction_id, asset_id)).fetchone()[0]
            if produced or consumed:
                transactions += 1
            created += max(0, produced - consumed)
            removed += max(0, consumed - produced)
        return created, removed, transactions

    def _participation(self, db, asset_id, start, end, historical=False):
        payers, earners, settled = set(), set(), 0
        native = self.service.config.asset["id"]
        for row in db.execute("""SELECT j.owner, j.worker, j.spec FROM currency_jobs j JOIN currency_transactions t ON t.transaction_id=j.settlement_id
                WHERE j.state='settled' AND t.created_at>=? AND t.created_at<?""", (start, end)):
            terms = json.loads(row["spec"])
            if terms.get("settlementAssetId", native) != asset_id:
                continue
            settled += 1
            payers.add(terms.get("requesterOperatorId", "unadmitted:" + row["owner"]) if historical else self.service._operator(row["owner"])["operatorId"])
            admitted = {item["passportId"]: item["operatorId"] for item in terms.get("admissions", [])} if historical else {}
            for passport in [row["worker"], *terms["job"]["verifierPassportIds"]]:
                earners.add(admitted.get(passport, "unadmitted:" + passport) if historical else self.service._operator(passport)["operatorId"])
        return len(payers), len(earners), settled

    def build(self, db, epoch, *, historical=False):
        start, end = epoch * EPOCH_MS, (epoch + 1) * EPOCH_MS
        config = self.service.config
        assets, leaves = [], {}
        for asset in [config.asset, *[item for item in self.service.assets.all(db) if item["id"] != config.asset["id"]]]:
            if historical:
                initialized = db.execute("SELECT t.created_at FROM prs_assets a JOIN currency_transactions t ON t.transaction_id=a.transaction_id WHERE a.id=?", (asset["id"],)).fetchone()
                if initialized is None:
                    initialized = db.execute("SELECT created_at FROM currency_backed_assets WHERE id=?", (asset["id"],)).fetchone()
                if initialized is None or initialized[0] >= end:
                    continue
            balances, reserved = self._balances(db, asset["id"], end)
            total = sum(amount for _, amount in balances)
            supply = self.service.assets.supply(db, asset["id"], at=end)
            # A report never signs a total the ledger does not add up to.
            require(total == supply, "supply-report-inconsistent", 503)
            tree = sum_levels([sum_leaf(owner, amount) for owner, amount in balances]) if balances else [[(hashlib.sha256(b"\x02").digest(), 0)]]
            ranked = sorted((amount for _, amount in balances), reverse=True)
            created, removed, transactions = self._flows(db, asset["id"], start, end)
            payers, earners, settled = self._participation(db, asset["id"], start, end, historical=historical)
            assets.append({"assetId": asset["id"], "symbol": asset["symbol"], "decimals": asset["decimals"], "supply": str(supply),
                "spendable": str(total - reserved), "reserved": str(reserved), "holders": len(balances),
                "balanceRoot": tree[-1][0][0].hex(), "balanceTotal": str(tree[-1][0][1]),
                "topHoldersShareBps": (sum(ranked[:TOP_HOLDERS]) * 10000 // total) if total else 0,
                "created": str(created), "removed": str(removed), "transactions": transactions,
                "payingOperators": payers, "earningOperators": earners, "settledJobs": settled})
            leaves[asset["id"]] = [[owner, str(amount)] for owner, amount in balances]
        body = {"format": REPORT_FORMAT, "networkId": config.network_id, "epoch": epoch, "periodStart": start, "periodEnd": end, "assets": assets}
        return self.service._signed_record(body, REPORT_DOMAIN), leaves

    def report(self, db, epoch, now):
        """The stored report for a finished day, built on first request."""
        require(epoch < epoch_of(now), "supply-report-period-open", 409)
        row = db.execute("SELECT body FROM currency_supply_reports WHERE epoch=?", (epoch,)).fetchone()
        if row:
            return json.loads(row[0])
        signed, leaves = self.build(db, epoch)
        db.execute("INSERT INTO currency_supply_reports VALUES (?,?,?)", (epoch, canonical(signed), json.dumps(leaves, separators=(",", ":"))))
        return signed

    def latest(self, db, now):
        first = db.execute("SELECT min(created_at) FROM currency_transactions").fetchone()[0]
        require(first is not None and epoch_of(first) < epoch_of(now), "supply-report-unavailable", 404)
        return self.report(db, epoch_of(now) - 1, now)

    def report_v2(self, db, epoch, now):
        return self.network.report(db, epoch, now)

    def latest_v2(self, db, now):
        return self.network.report(db, epoch_of(now) - 1, now)

    # Signed-request actions.
    def supply_report(self, db, payload, identity, reference, now):
        exact_keys(payload, {"epoch"})
        if self.service.request_version == "particle-currency-request-v2":
            return self.report_v2(db, integer(payload["epoch"]) if "epoch" in payload else epoch_of(now) - 1, now)
        if "epoch" in payload:
            integer(payload["epoch"])
            return self.report(db, payload["epoch"], now)
        return self.latest(db, now)

    def balance_proof(self, db, payload, identity, reference, now):
        """The caller's own path from balance to the published root."""
        exact_keys(payload, {"epoch", "assetId"}, required=("assetId",))
        if self.service.request_version == "particle-currency-request-v2":
            return self.network.balance_proof(db, payload, identity, now)
        report = self.report(db, payload["epoch"], now) if "epoch" in payload else self.latest(db, now)
        epoch = report["body"]["epoch"]
        leaves = json.loads(db.execute("SELECT leaves FROM currency_supply_reports WHERE epoch=?", (epoch,)).fetchone()[0])
        require(payload["assetId"] in leaves, "asset-not-registered", 404)
        rows, owner = leaves[payload["assetId"]], identity["passportId"]
        index = next((position for position, (holder, _) in enumerate(rows) if holder == owner), None)
        base = {"epoch": epoch, "assetId": payload["assetId"], "owner": owner}
        if index is None:
            return {**base, "included": False, "amount": "0"}
        tree = sum_levels([sum_leaf(holder, int(amount)) for holder, amount in rows])
        return {**base, "included": True, "amount": rows[index][1], "index": index, "count": len(rows), "path": sum_proof(tree, index)}


def exact_keys(payload, allowed, required=()):
    require(type(payload) is dict and set(payload) <= set(allowed) and set(required) <= set(payload), "record-fields-invalid")
