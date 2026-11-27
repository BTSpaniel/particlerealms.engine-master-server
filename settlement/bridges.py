# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Explicitly admitted service-ledger bridges; locked backing has no unsafe timeout.

A destination may mint once or permanently reject a lock. Only a verified burn
or rejection releases that lock. Signature trust is confined to the configured
ledger pair, asset pair and immutable bridge policy; registration grants none.
"""
import json

from .contracts import canonical, content_id, digest_id, exact, identifier, integer, passport_id, require, signing_bytes, units
from .identity import fingerprint, public_key_hex, sign_hex, verify

DOMAIN = "particle-currency.bridge-event.signature"
FORMAT = "particle-currency-bridge-event-v1"


def validate_bridges(policies):
    require(type(policies) in (tuple, list) and len(policies) <= 32, "bridge-policies-invalid")
    seen = set()
    for policy in policies:
        exact(policy, {"bridgeId", "backingLedgerId", "backingAssetId", "backingServicePublicKeyHex",
                       "representationLedgerId", "representationAsset", "representationServicePublicKeyHex"})
        identifier(policy["bridgeId"])
        require(policy["bridgeId"] not in seen, "bridge-policy-duplicate")
        seen.add(policy["bridgeId"])
        digest_id(policy["backingLedgerId"]); digest_id(policy["representationLedgerId"])
        require(policy["backingLedgerId"] != policy["representationLedgerId"], "bridge-ledgers-identical")
        identifier(policy["backingAssetId"])
        fingerprint(policy["backingServicePublicKeyHex"]); fingerprint(policy["representationServicePublicKeyHex"])
        asset = exact(policy["representationAsset"], {"format", "id", "displayName", "symbol", "decimals"})
        require(asset["format"] == "particle-currency-asset-v1", "asset-manifest-invalid")
        identifier(asset["id"]); identifier(asset["symbol"]); integer(asset["decimals"], 0, 18)
        require(type(asset["displayName"]) is str and 1 <= len(asset["displayName"]) <= 128, "asset-manifest-invalid")


class BackedAssets:
    def __init__(self, service):
        self.service = service
        validate_bridges(service.config.bridges)
        self.policies = {row["bridgeId"]: row for row in service.config.bridges}

    def initialize(self, db, now):
        stored = dict(db.execute("SELECT key,value FROM currency_meta WHERE key LIKE 'bridge-policy:%'"))
        require(all(key.removeprefix("bridge-policy:") in self.policies for key in stored), "bridge-policy-removal-forbidden", 503)
        for bridge_id, policy in self.policies.items():
            side = self._side(policy)
            encoded = canonical(policy)
            key = "bridge-policy:" + bridge_id
            require(key not in stored or stored[key] == encoded, "immutable-bridge-policy-changed", 503)
            db.execute("INSERT OR IGNORE INTO currency_meta VALUES (?,?)", (key, encoded))
            if side == "backing":
                self.service.assets.get(db, policy["backingAssetId"])
                require(db.execute("SELECT 1 FROM currency_backed_assets WHERE id=?", (policy["backingAssetId"],)).fetchone() is None, "nested-backing-forbidden", 503)
            else:
                asset = policy["representationAsset"]
                require(db.execute("SELECT 1 FROM prs_assets WHERE id=?", (asset["id"],)).fetchone() is None, "backed-asset-id-collision", 503)
                row = db.execute("SELECT policy FROM currency_backed_assets WHERE id=?", (asset["id"],)).fetchone()
                require(row is None or row[0] == encoded, "backed-asset-policy-conflict", 503)
                if row is None:
                    db.execute("INSERT INTO currency_backed_assets VALUES (?,?,?,?)", (asset["id"], canonical(asset), encoded, now))

    def _side(self, policy):
        ledger = self.service.ledger_id
        side = "backing" if ledger == policy["backingLedgerId"] else "representation"
        require(ledger == policy[side + "LedgerId"] and public_key_hex(self.service.config.private_key) == policy[side + "ServicePublicKeyHex"], "bridge-local-ledger-mismatch", 503)
        return side

    def _policy(self, bridge_id, side):
        identifier(bridge_id)
        policy = self.policies.get(bridge_id)
        require(policy is not None, "bridge-not-admitted", 403)
        require(self._side(policy) == side, "bridge-side-invalid", 403)
        return policy

    def _proof(self, db, policy, kind, lock_id, amount, recipient, transaction_id, reference, now):
        side = self._side(policy)
        body = {"format": FORMAT, "kind": kind, "bridgeId": policy["bridgeId"], "ledgerId": self.service.ledger_id,
                "policyId": content_id(policy, "particle-currency.bridge-policy", "particle-currency-bridge-policy-v1"),
                "counterLedgerId": policy["representationLedgerId" if side == "backing" else "backingLedgerId"],
                "lockId": lock_id, "amount": str(amount), "recipientPassportId": recipient,
                "transactionId": transaction_id, "reference": reference, "createdAt": now}
        body["eventId"] = content_id(body, "particle-currency.bridge-event", FORMAT)
        proof = {"body": body, "signerPublicKeyHex": public_key_hex(self.service.config.private_key),
                 "signatureHex": sign_hex(self.service.config.private_key, signing_bytes(body, DOMAIN, FORMAT))}
        db.execute("INSERT INTO currency_bridge_proofs VALUES (?,?,?,?,?,?)", (body["eventId"], policy["bridgeId"], lock_id, kind, canonical(proof), now))
        return proof

    def _verify(self, policy, proof, kinds):
        exact(proof, {"body", "signerPublicKeyHex", "signatureHex"})
        body = exact(proof["body"], {"format", "kind", "bridgeId", "policyId", "ledgerId", "counterLedgerId", "lockId", "amount",
                                     "recipientPassportId", "transactionId", "reference", "createdAt", "eventId"})
        side = "representation" if self._side(policy) == "backing" else "backing"
        require(body["format"] == FORMAT and body["kind"] in kinds and body["bridgeId"] == policy["bridgeId"], "bridge-proof-kind-invalid")
        require(body["policyId"] == content_id(policy, "particle-currency.bridge-policy", "particle-currency-bridge-policy-v1"), "bridge-proof-policy-mismatch", 403)
        require(body["ledgerId"] == policy[side + "LedgerId"] and body["counterLedgerId"] == self.service.ledger_id,
                "bridge-proof-ledger-mismatch", 403)
        require(proof["signerPublicKeyHex"] == policy[side + "ServicePublicKeyHex"], "bridge-proof-authority-invalid", 403)
        verify(proof["signerPublicKeyHex"], proof["signatureHex"], signing_bytes(body, DOMAIN, FORMAT))
        digest_id(body["lockId"]); digest_id(body["reference"]); passport_id(body["recipientPassportId"])
        units(body["amount"]); integer(body["createdAt"])
        if body["kind"] != "reject":
            digest_id(body["transactionId"])
        else:
            require(body["transactionId"] is None, "bridge-rejection-transaction-invalid")
        material = {key: value for key, value in body.items() if key != "eventId"}
        require(body["eventId"] == content_id(material, "particle-currency.bridge-event", FORMAT), "bridge-proof-id-invalid")
        return body

    def lock(self, db, payload, identity, reference, now):
        exact(payload, {"bridgeId", "amount", "recipientPassportId"})
        policy = self._policy(payload["bridgeId"], "backing")
        require(self.service.config.transfers_enabled, "transfers-disabled", 403)
        owner, recipient = identity["passportId"], passport_id(payload["recipientPassportId"])
        amount = units(payload["amount"])
        lock_id = content_id({"ledgerId": self.service.ledger_id, "reference": reference, **payload}, "particle-currency.bridge-lock", "particle-currency-bridge-lock-v1")
        asset = policy["backingAssetId"]
        inputs, change = self.service._select(db, owner, amount, asset)
        outputs = [{"owner": owner, "amount": str(amount), "asset": asset, "escrowJob": "bridge:" + lock_id}]
        if change:
            outputs.append({"owner": owner, "amount": str(change), "asset": asset, "escrowJob": None})
        receipt = self.service._commit(db, "bridge.lock", inputs, outputs, lock_id, now)
        proof = self._proof(db, policy, "lock", lock_id, amount, recipient, receipt["body"]["transactionId"], reference, now)
        db.execute("INSERT INTO currency_bridge_locks VALUES (?,?,?,?,?,?,?,?,?)", (lock_id, policy["bridgeId"], owner, recipient, asset, amount, amount, canonical(proof), receipt["body"]["transactionId"]))
        return {"lockId": lock_id, "proof": proof, "receipt": receipt}

    def mint(self, db, payload, identity, reference, now):
        return self._accept_lock(db, payload, identity, reference, now, reject=False)

    def reject(self, db, payload, identity, reference, now):
        return self._accept_lock(db, payload, identity, reference, now, reject=True)

    def _accept_lock(self, db, payload, identity, reference, now, reject):
        exact(payload, {"bridgeId", "proof"})
        policy = self._policy(payload["bridgeId"], "representation")
        body = self._verify(policy, payload["proof"], {"lock"})
        require(identity["passportId"] == body["recipientPassportId"], "bridge-recipient-required", 403)
        require(db.execute("SELECT 1 FROM currency_bridge_claims WHERE remote_ledger=? AND event_id=?", (body["ledgerId"], body["lockId"])).fetchone() is None, "bridge-lock-already-resolved", 409)
        amount, lock_id = units(body["amount"]), body["lockId"]
        transaction_id = None
        if reject:
            proof = self._proof(db, policy, "reject", lock_id, amount, identity["passportId"], None, reference, now)
            result = {"lockId": lock_id, "proof": proof, "state": "rejected"}
        else:
            asset = policy["representationAsset"]["id"]
            receipt = self.service._commit(db, "bridge.mint", [], [{"owner": body["recipientPassportId"], "asset": asset, "amount": str(amount), "escrowJob": None}], body["eventId"], now, mint={asset: amount})
            transaction_id = receipt["body"]["transactionId"]
            result = {"lockId": lock_id, "state": "minted", "receipt": receipt}
        db.execute("INSERT INTO currency_bridge_claims VALUES (?,?,?,?,?,0,?,?)", (body["ledgerId"], lock_id, policy["bridgeId"], "reject" if reject else "mint", amount, canonical(payload["proof"]), transaction_id))
        return result

    def burn(self, db, payload, identity, reference, now):
        exact(payload, {"bridgeId", "lockId", "amount", "recipientPassportId"})
        policy = self._policy(payload["bridgeId"], "representation")
        digest_id(payload["lockId"])
        recipient, amount = passport_id(payload["recipientPassportId"]), units(payload["amount"])
        claim = db.execute("SELECT * FROM currency_bridge_claims WHERE remote_ledger=? AND event_id=?", (policy["backingLedgerId"], payload["lockId"])).fetchone()
        require(claim is not None and claim["kind"] == "mint" and claim["bridge_id"] == policy["bridgeId"] and amount <= claim["amount"] - claim["burned"], "bridge-backing-unavailable", 409)
        asset, owner = policy["representationAsset"]["id"], identity["passportId"]
        inputs, change = self.service._select(db, owner, amount, asset)
        outputs = [{"owner": owner, "asset": asset, "amount": str(change), "escrowJob": None}] if change else []
        receipt = self.service._commit(db, "bridge.burn", inputs, outputs, reference, now, burn={asset: amount})
        db.execute("UPDATE currency_bridge_claims SET burned=burned+? WHERE remote_ledger=? AND event_id=?", (amount, policy["backingLedgerId"], payload["lockId"]))
        proof = self._proof(db, policy, "burn", payload["lockId"], amount, recipient, receipt["body"]["transactionId"], reference, now)
        return {"lockId": payload["lockId"], "proof": proof, "receipt": receipt}

    def release(self, db, payload, identity, reference, now):
        exact(payload, {"bridgeId", "proof"})
        policy = self._policy(payload["bridgeId"], "backing")
        body = self._verify(policy, payload["proof"], {"burn", "reject"})
        lock = db.execute("SELECT * FROM currency_bridge_locks WHERE id=?", (body["lockId"],)).fetchone()
        require(lock is not None and lock["bridge_id"] == policy["bridgeId"], "bridge-lock-not-found", 404)
        amount = units(body["amount"])
        require(db.execute("SELECT 1 FROM currency_bridge_claims WHERE remote_ledger=? AND event_id=?", (body["ledgerId"], body["eventId"])).fetchone() is None, "bridge-proof-already-used", 409)
        require(amount <= lock["remaining"], "bridge-backing-unavailable", 409)
        recipient = body["recipientPassportId"]
        if body["kind"] == "reject":
            require(amount == lock["amount"] and lock["remaining"] == lock["amount"] and recipient == lock["recipient"], "bridge-rejection-invalid", 409)
            recipient = lock["owner"]
        inputs = [row[0] for row in db.execute("SELECT output_id FROM currency_outputs WHERE escrow_job=? AND spent_by IS NULL ORDER BY output_id", ("bridge:" + lock["id"],))]
        outputs = [{"owner": recipient, "asset": lock["asset"], "amount": str(amount), "escrowJob": None}]
        remaining = lock["remaining"] - amount
        if remaining:
            outputs.append({"owner": lock["owner"], "asset": lock["asset"], "amount": str(remaining), "escrowJob": "bridge:" + lock["id"]})
        receipt = self.service._commit(db, "bridge.release", inputs, outputs, body["eventId"], now)
        db.execute("UPDATE currency_bridge_locks SET remaining=? WHERE id=?", (remaining, lock["id"]))
        db.execute("INSERT INTO currency_bridge_claims VALUES (?,?,?,?,?,0,?,?)", (body["ledgerId"], body["eventId"], policy["bridgeId"], "release", amount, canonical(payload["proof"]), receipt["body"]["transactionId"]))
        return {"lockId": lock["id"], "releasedAmount": str(amount), "remainingAmount": str(remaining), "receipt": receipt}
