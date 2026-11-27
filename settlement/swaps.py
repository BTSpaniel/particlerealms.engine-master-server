# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Funded SHA-256 hashlocks with durable, exclusive claim/refund transitions.

The recipient must verify BOTH ledgers' finalized locks and the refund-time gap
before revealing the preimage. An unrelated transfer never completes this swap.
"""
import hashlib
import json
import re

from .contracts import canonical, content_id, digest_id, exact, integer, passport_id, require, units


class HashlockedSwaps:
    def __init__(self, service):
        self.service = service

    def lock(self, db, payload, identity, reference, now):
        exact(payload, {"assetId", "amount", "recipientPassportId", "hashlock", "expiresAt", "counterLedgerId", "counterAssetId", "counterAmount"})
        require(self.service.config.transfers_enabled, "transfers-disabled", 403)
        asset = self.service.assets.get(db, payload["assetId"])["id"]
        amount = units(payload["amount"])
        recipient = passport_id(payload["recipientPassportId"])
        digest_id(payload["hashlock"]); digest_id(payload["counterLedgerId"])
        from .contracts import identifier
        identifier(payload["counterAssetId"]); units(payload["counterAmount"])
        require(payload["counterLedgerId"] != self.service.ledger_id, "swap-counter-ledger-invalid")
        integer(payload["expiresAt"], now + 60000, now + 7 * 86400000)
        owner = identity["passportId"]
        require(owner != recipient, "swap-self-exchange-invalid")
        body = {"format": "particle-currency-swap-lock-v1", "ledgerId": self.service.ledger_id,
                "ownerPassportId": owner, "reference": reference, "createdAt": now, **payload}
        lock_id = content_id(body, "particle-currency.swap-lock", body["format"])
        inputs, change = self.service._select(db, owner, amount, asset)
        outputs = [{"owner": owner, "amount": str(amount), "asset": asset, "escrowJob": "swap:" + lock_id}]
        if change:
            outputs.append({"owner": owner, "amount": str(change), "asset": asset, "escrowJob": None})
        receipt = self.service._commit(db, "swap.lock", inputs, outputs, lock_id, now)
        db.execute("INSERT INTO currency_swap_locks VALUES (?,?,?,?,?,?,?,'locked',?,?,NULL)",
            (lock_id, owner, recipient, asset, amount, payload["hashlock"], payload["expiresAt"], canonical(body), receipt["body"]["transactionId"]))
        return {"lockId": lock_id, "terms": body, "state": "locked", "receipt": receipt}

    def _row(self, db, payload, identity):
        digest_id(payload["lockId"])
        row = db.execute("SELECT * FROM currency_swap_locks WHERE id=?", (payload["lockId"],)).fetchone()
        require(row is not None, "swap-not-found", 404)
        require(identity["passportId"] in (row["owner"], row["recipient"]), "swap-not-authorized", 403)
        return row

    def status(self, db, payload, identity, reference, now):
        exact(payload, {"lockId"})
        row = self._row(db, payload, identity)
        result = {"lockId": row["id"], "terms": json.loads(row["body"]), "state": row["state"],
                  "receipt": self.service._receipt(db, row["transaction_id"])}
        if row["resolution_id"]:
            result["resolutionReceipt"] = self.service._receipt(db, row["resolution_id"])
            if row["state"] == "claimed":
                result["preimageHex"] = db.execute("SELECT value FROM currency_meta WHERE key=?", ("swap-preimage:" + row["id"],)).fetchone()[0]
        return result

    def claim(self, db, payload, identity, reference, now):
        exact(payload, {"lockId", "preimageHex"})
        require(type(payload["preimageHex"]) is str and re.fullmatch(r"[0-9a-f]{64}", payload["preimageHex"]), "swap-preimage-invalid")
        row = self._row(db, payload, identity)
        require(identity["passportId"] == row["recipient"], "swap-recipient-required", 403)
        require("sha256:256:" + hashlib.sha256(bytes.fromhex(payload["preimageHex"])).hexdigest() == row["hashlock"], "swap-preimage-mismatch")
        if row["state"] == "claimed":
            return self.status(db, {"lockId": row["id"]}, identity, reference, now)
        require(row["state"] == "locked" and now < row["expires_at"], "swap-not-claimable", 409)
        db.execute("INSERT INTO currency_meta VALUES (?,?)", ("swap-preimage:" + row["id"], payload["preimageHex"]))
        self._resolve(db, row, row["recipient"], "claimed", "swap.claim", now)
        return self.status(db, {"lockId": row["id"]}, identity, reference, now)

    def refund(self, db, payload, identity, reference, now):
        exact(payload, {"lockId"})
        row = self._row(db, payload, identity)
        require(identity["passportId"] == row["owner"], "swap-owner-required", 403)
        if row["state"] == "refunded":
            return self.status(db, payload, identity, reference, now)
        require(row["state"] == "locked" and now >= row["expires_at"], "swap-not-refundable", 409)
        self._resolve(db, row, row["owner"], "refunded", "swap.refund", now)
        return self.status(db, payload, identity, reference, now)

    def _resolve(self, db, row, recipient, state, kind, now):
        inputs = [item[0] for item in db.execute("SELECT output_id FROM currency_outputs WHERE escrow_job=? AND spent_by IS NULL ORDER BY output_id", ("swap:" + row["id"],))]
        receipt = self.service._commit(db, kind, inputs, [{"owner": recipient, "amount": str(row["amount"]), "asset": row["asset"], "escrowJob": None}], row["id"], now)
        db.execute("UPDATE currency_swap_locks SET state=?,resolution_id=? WHERE id=? AND state='locked'", (state, receipt["body"]["transactionId"], row["id"]))
