# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Asset-specific immutable initialization layered over the original native genesis."""
import json
from .contracts import canonical, content_id, identifier, require, units


class AssetRegistry:
    def __init__(self, service):
        self.service = service

    def initialize(self, db, now):
        config = self.service.config
        native_genesis = db.execute("SELECT value FROM currency_meta WHERE key='genesis'").fetchone()[0]
        transaction = db.execute("SELECT transaction_id FROM currency_transactions WHERE kind='genesis' ORDER BY sequence LIMIT 1").fetchone()[0]
        native = db.execute("SELECT initialization FROM prs_assets WHERE id=?", (config.asset["id"],)).fetchone()
        if native:
            require(native[0] == native_genesis, "native-asset-initialization-changed", 503)
        else:
            db.execute("INSERT INTO prs_assets VALUES (?,?,?,?,?,?)", (config.asset["id"], canonical(config.asset), "native-genesis-v1", native_genesis, units(config.genesis_amount), transaction))
        for record in (config.prs or {}).get("assets", []):
            asset_id = record["manifest"]["id"]
            encoded = canonical({"networkId": config.network_id, **record})
            previous = db.execute("SELECT initialization FROM prs_assets WHERE id=? OR initialization_id=?", (asset_id, record["initializationId"])).fetchall()
            if previous:
                require(len(previous) == 1 and previous[0][0] == encoded, "immutable-asset-initialization-changed", 503)
                continue
            outputs = [{"owner": item["passportId"], "amount": item["amount"], "asset": asset_id, "escrowJob": None} for item in record["allocations"]]
            reference = content_id(json.loads(encoded), "particle-resource.asset-initialization", "particle-resource-asset-initialization-v1")
            receipt = self.service._commit(db, "asset.initialize", [], outputs, reference, now, genesis_asset=asset_id)
            db.execute("INSERT INTO prs_assets VALUES (?,?,?,?,?,?)", (asset_id, canonical(record["manifest"]), record["initializationId"], encoded, sum(units(item["amount"]) for item in record["allocations"]), receipt["body"]["transactionId"]))

    def get(self, db, asset_id=None):
        asset_id = identifier(asset_id or self.service.config.asset["id"])
        if asset_id == self.service.config.asset["id"]:
            return self.service.config.asset
        row = db.execute("SELECT manifest FROM prs_assets WHERE id=? UNION ALL SELECT manifest FROM currency_backed_assets WHERE id=?", (asset_id, asset_id)).fetchone()
        require(row is not None, "asset-not-registered", 404)
        return json.loads(row[0])

    def supply(self, db, asset_id, at=None):
        """Initial supply plus recorded mints less burns, optionally as of time `at`."""
        if asset_id == self.service.config.asset["id"]:
            base, initialized = units(self.service.config.genesis_amount), db.execute("SELECT created_at FROM currency_transactions WHERE kind='genesis' ORDER BY sequence LIMIT 1").fetchone()
        else:
            row = db.execute("SELECT supply,transaction_id FROM prs_assets WHERE id=?", (asset_id,)).fetchone()
            if row is not None:
                base, initialized = row[0], db.execute("SELECT created_at FROM currency_transactions WHERE transaction_id=?", (row[1],)).fetchone()
            else:
                initialized = db.execute("SELECT created_at FROM currency_backed_assets WHERE id=?", (asset_id,)).fetchone()
                require(initialized is not None, "asset-not-registered")
                base = 0
        if at is not None and (initialized is None or initialized[0] >= at):
            return 0
        query, values = "SELECT COALESCE(sum(minted-burned),0) FROM currency_supply_changes WHERE asset=?", [asset_id]
        if at is not None:
            query += " AND created_at<?"; values.append(at)
        return base + db.execute(query, values).fetchone()[0]

    def all(self, db):
        return [json.loads(row[0]) for row in db.execute("SELECT manifest FROM (SELECT id,manifest FROM prs_assets UNION ALL SELECT id,manifest FROM currency_backed_assets) ORDER BY id")]

    def describe(self, db, manifest):
        """V2 presentation metadata leaves every immutable genesis manifest intact."""
        if self.service.request_version == "particle-currency-request-v1":
            return manifest
        result = {**manifest, "issuerLedgerId": self.service.ledger_id}
        row = db.execute("SELECT policy FROM currency_backed_assets WHERE id=?", (manifest["id"],)).fetchone()
        if row:
            policy = json.loads(row[0])
            result["representation"] = {"kind": "backed", "underlying": {
                "issuerLedgerId": policy["backingLedgerId"], "assetId": policy["backingAssetId"]},
                "bridgeId": policy["bridgeId"], "backingPolicyId": content_id(policy, "particle-currency.bridge-policy", "particle-currency-bridge-policy-v1")}
        return result
