# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Single-authority, conserved USO settlement with durable idempotent receipts.

One SQLite write transaction includes input consumption, created outputs, request
dedupe, audit receipt and outbox. Compute votes establish payment eligibility;
they do not grant validators permission to mint or directly mutate balances.
"""
from __future__ import annotations

import json
import logging
import time
import threading
from contextlib import nullcontext

from .contracts import (REQUEST_FORMAT, SettlementError, canonical, content_id,
                        digest_id, exact, identifier, integer, passport_id, require,
                        signing_bytes, units)
from .identity import authenticate, public_key_hex, sign_hex, signed_response, verify_passport_record
from .storage import LedgerStore
from .read_replay import TRANSIENT_REQUEST_ACTIONS, ReadReplayCache
from .workload import validate_input, validate_result
from .verification import effective_verification_policy, select_verifiers, verify_auditor_quorum

logger = logging.getLogger(__name__)


class SettlementService:
    def __init__(self, config, clock=None, store=None):
        self.config = config
        self.store = store if store is not None else LedgerStore(config.database_path)
        if hasattr(self.store, "configure_storage"):
            self.store.configure_storage(config.storage_limit_bytes, config.recovery_reserve_bytes, config.min_free_bytes)
        self.clock = clock or (lambda: time.time_ns() // 1000000)
        self._request_lock = threading.RLock()
        self._request_context = threading.local()
        self.known_networks = frozenset(config.network_pricing_policies)
        self.read_replay = ReadReplayCache()
        self.enable_read_replay = True
        self.durable_rejections = True
        self.genesis_manifest = {"networkId": config.network_id, "asset": config.asset,
            "treasuryPassportId": config.treasury_passport_id, "genesisAmount": config.genesis_amount,
            "servicePublicKeyHex": public_key_hex(config.private_key)}
        self.ledger_id = content_id(self.genesis_manifest, "particle-currency.ledger", "particle-currency-ledger-v1")
        from .pricing import NetworkPricing
        self.pricing = NetworkPricing(self)
        self.operators = {row["passportId"]: row for row in config.operators}
        from .hosting import HostingAuthority
        self.hosting = HostingAuthority(self)
        from .assets import AssetRegistry
        self.assets = AssetRegistry(self)
        from .exchange import ExchangeMarket
        from .resources import ResourceMarket
        from .supply import SupplyReports
        from .issuance import Issuance
        self.supply = SupplyReports(self)
        self.issuance = Issuance(self)
        self.exchange = ExchangeMarket(self)
        self.resources = ResourceMarket(self)
        from .demand_budgets import DemandBudgets
        from .evidence_guard import EvidenceGuard
        self.demands = DemandBudgets(self)
        self.evidence = EvidenceGuard(self)
        from .swaps import HashlockedSwaps
        self.swaps = HashlockedSwaps(self)
        from .bridges import BackedAssets
        self.bridges = BackedAssets(self)
        from .entities import EntityRegistry
        self.entities = EntityRegistry(self)

    async def initialize(self):
        await self.store.initialize()
        recovery = self.store.recovery_write(True) if hasattr(self.store, "recovery_write") else nullcontext()
        with recovery:
            self._initialize_state()

    def _initialize_state(self):
        with self.store.transaction() as db:
            manifest = self.genesis_manifest
            encoded = canonical(manifest)
            row = db.execute("SELECT value FROM currency_meta WHERE key='genesis'").fetchone()
            if row:
                require(row[0] == encoded, "immutable-genesis-config-changed", 503)
            else:
                require(db.execute("SELECT count(*) FROM currency_transactions").fetchone()[0] == 0, "genesis-ledger-not-empty", 503)
                allocation = {"owner": self.config.treasury_passport_id,
                              "amount": self.config.genesis_amount, "escrowJob": None}
                self._commit(db, "genesis", [], [allocation], content_id(manifest, "particle-currency.genesis", "particle-currency-genesis-v1"), self.clock(), genesis=True)
                db.execute("INSERT INTO currency_meta VALUES ('genesis',?)", (encoded,))
            self.assets.initialize(db, self.clock())
            self.bridges.initialize(db, self.clock())
            self.pricing.initialize(db)
            self.known_networks = frozenset(row[0] for row in db.execute("SELECT network_id FROM currency_network_alias_history"))
            # Index historical claims without rewriting their signed v1 receipts.
            for existing in db.execute("SELECT id,owner,spec FROM currency_jobs"):
                job = json.loads(existing["spec"])["job"]
                if job["workloadKind"] in ("blast-scalar-v1", "cmp-chunk-sha256-v1"):
                    db.execute("INSERT OR IGNORE INTO prs_work_claims VALUES (?,?,?,?,?)", (existing["owner"], job["applicationId"], job["accordTaskId"], job["inputDigest"], existing["id"]))
            db.execute("UPDATE currency_admissions SET admitted=0")
            for operator in self.config.operators:
                previous = db.execute("SELECT operator_id FROM currency_admissions WHERE passport_id=?", (operator["passportId"],)).fetchone()
                require(previous is None or previous[0] == operator["operatorId"], "operator-identity-reassignment-forbidden", 503)
                db.execute("INSERT INTO currency_admissions VALUES (?,?,1,?) ON CONFLICT(passport_id) DO UPDATE SET admitted=1,record=excluded.record", (operator["passportId"], operator["operatorId"], canonical(operator)))
        logger.info("Settlement initialized network=%s policy=%s", self.config.network_id, self.config.policy_id)

    def status(self):
        # Current prices are ledger state; bootstrap configuration may be older
        # than an authenticated, finalized controller update.
        recovery = self.store.recovery_write(True) if hasattr(self.store, "recovery_write") else nullcontext()
        with self._request_lock, recovery, self.store.transaction() as db:
            pricing = {network: self.pricing.latest(db, network) for network in self.config.network_pricing_policies}
        return signed_response(self.config.private_key, self.config.network_id, "status", {
            "enabled": True, "asset": self.config.asset, "policyId": self.config.policy_id,
            "ledgerId": self.ledger_id, "settlementMode": "service", "requestVersions": [1, 2],
            "pricingPolicyRevision": pricing[self.config.network_id]["revision"],
            "networkPolicies": [{"networkId": network, "pricingPolicyRevision": policy["revision"]}
                                for network, policy in sorted(pricing.items())],
            "transfersEnabled": self.config.transfers_enabled,
            "computeEnabled": self.config.compute_enabled,
            "modes": sorted(self.config.policy["modes"]) if self.config.compute_enabled else [],
            "maximumHeartbeatMs": self.config.policy["maximumHeartbeatMs"],
            "servicePublicKeyHex": public_key_hex(self.config.private_key),
        }, self.clock())

    def handle(self, envelope, expected_action=None):
        from .storage_budget import RECOVERY_ACTIONS
        body = envelope.get("body", {}) if type(envelope) is dict else {}
        recovery = type(body) is dict and body.get("action") in RECOVERY_ACTIONS
        budget_context = self.store.recovery_write(recovery) if hasattr(self.store, "recovery_write") else nullcontext()
        with self._request_lock:
            previous = getattr(self._request_context, "version", REQUEST_FORMAT)
            previous_network = getattr(self._request_context, "network", self.config.network_id)
            self._request_context.version = body.get("format", REQUEST_FORMAT) if type(body) is dict else REQUEST_FORMAT
            self._request_context.network = body.get("networkId", self.config.network_id) if type(body) is dict else self.config.network_id
            try:
                with budget_context:
                    try:
                        return self._handle(envelope, expected_action)
                    except SettlementError as error:
                        if self.durable_rejections:
                            from .outcomes import rejected_outcome
                            outcome = rejected_outcome(self, envelope, expected_action, error)
                            if outcome is not None:
                                response, previously_committed = outcome
                                if previously_committed:
                                    return response
                                error.authenticated_response = response
                        raise
            finally:
                self._request_context.version = previous
                self._request_context.network = previous_network

    @property
    def request_version(self):
        return getattr(self._request_context, "version", REQUEST_FORMAT)

    @property
    def request_network(self):
        return getattr(self._request_context, "network", self.config.network_id) if self.request_version != REQUEST_FORMAT else self.config.network_id

    def network_is_active(self, network_id):
        return isinstance(network_id, str) and network_id in self.config.network_pricing_policies

    def authenticate_request(self, envelope, now, *, allow_expired=False, allow_history=False):
        body = envelope.get("body") if type(envelope) is dict else None
        network = self.config.network_id
        if type(body) is dict and body.get("format") == "particle-currency-request-v2":
            network = body.get("networkId")
            require(isinstance(network, str) and (self.network_is_active(network)
                    or allow_history and network in self.known_networks), "network-not-approved", 401)
        return authenticate(envelope, network, now, allow_expired=allow_expired, ledger_id=self.ledger_id)

    def _response(self, request_id, result, now, ledger_id=None, network_id=None, request_digest=None):
        return signed_response(self.config.private_key, network_id or self.request_network, request_id, result, now, ledger_id, request_digest)

    def _signed_record(self, body, domain):
        return {"body": body, "signerPublicKeyHex": public_key_hex(self.config.private_key),
                "signatureHex": sign_hex(self.config.private_key, signing_bytes(body, domain, body["format"]))}

    def _handle(self, envelope, expected_action=None):
        started = time.perf_counter()
        now = self.clock()
        body, identity = self.authenticate_request(envelope, now, allow_expired=True, allow_history=True)
        action, owner = body["action"], body["passportId"]
        require(expected_action is None or action == expected_action, "endpoint-action-mismatch")
        request_digest = content_id(body, "particle-currency.request", body["format"])
        response_ledger = self.ledger_id if body.get("ledgerId") is not None else None
        logger.debug("Settlement request entry action=%s request=%s", action, body["requestId"])
        try:
            with self.store.transaction() as db:
                # BEGIN IMMEDIATE can wait behind another writer. Recheck clocks,
                # grants and lineage at the actual authority/commit boundary.
                now = self.clock()
                body, identity = self.authenticate_request(envelope, now, allow_expired=True, allow_history=True)
                self._accept_identity(db, identity, persist=action != "wallet.operation")
                previous = db.execute("SELECT request_digest,response FROM currency_requests WHERE passport_id=? AND request_id=?", (owner, body["requestId"])).fetchone()
                if previous:
                    require(previous["request_digest"] == request_digest, "request-id-conflict", 409)
                    return self._response(body["requestId"], json.loads(previous["response"])["body"]["result"], now, response_ledger, request_digest=request_digest)
                require(self.network_is_active(body["networkId"]) or action == "wallet.operation", "network-policy-retired", 403)
                require(now < body["expiresAt"], "request-expired", 401)
                cached = self.read_replay.get(owner, body["requestId"], request_digest, now) if self.enable_read_replay else None
                if cached is not None:
                    return self._response(body["requestId"], cached, now, response_ledger, request_digest=request_digest)
                if action != "wallet.operation":
                    self.resources.expire(db, now)
                    self.exchange.expire(db, now)
                    self.demands.expire(db, now)
                handler = {
                    "wallet.snapshot": self._snapshot, "wallet.activity": self._activity,
                    "wallet.events": self._events, "wallet.operation": self._operation,
                    "wallet.supplyReport": self.supply.supply_report, "wallet.balanceProof": self.supply.balance_proof,
                    "wallet.issuance": self.issuance.wallet,
                    "network.pricing.current": self.pricing.current, "network.pricing.update": self.pricing.update,
                    "identity.update": self._identity_update,
                    "transfer.prepare": self._prepare, "transfer.submit": self._transfer,
                    "swap.lock": self.swaps.lock, "swap.claim": self.swaps.claim,
                    "swap.refund": self.swaps.refund, "swap.status": self.swaps.status,
                    "bridge.lock": self.bridges.lock, "bridge.mint": self.bridges.mint,
                    "bridge.burn": self.bridges.burn, "bridge.release": self.bridges.release,
                    "bridge.reject": self.bridges.reject,
                    "compute.heartbeat": self._heartbeat, "compute.assignments": self._assignments,
                    "compute.quote": self._quote, "compute.submit": self._fund,
                    "compute.status": self._job_status, "compute.result": self._result,
                    "compute.evidence": self._evidence, "compute.settle": self._settle,
                    "compute.cancel": self._cancel, "compute.refund": self._refund,
                    "compute.reassign": self._reassign,
                    "compute.accept": self.hosting.accept, "compute.decline": self.hosting.decline,
                    "compute.hosts": self.hosting.hosts,
                    "compute.proofCommit": self._proof_commit,
                    "compute.proofReveal": self._proof_reveal,
                }.get(action)
                if action == "wallet.paymentRequestCode":
                    from .payment_requests import payment_request_code
                    handler = lambda connection, payload, actor, digest, timestamp: payment_request_code(self, connection, payload, actor, digest, timestamp)
                if action in ("hosting.plan", "hosting.status", "hosting.commit", "hosting.window"):
                    handler = lambda connection, payload, actor, digest, timestamp: self.hosting.dispatch(connection, payload, actor, digest, timestamp, action)
                if action.startswith("resources."):
                    handler = lambda connection, payload, actor, digest, timestamp: self.resources.dispatch(connection, payload, actor, digest, timestamp, action)
                if action.startswith("exchange."):
                    handler = {"exchange.offer": self.exchange.offer, "exchange.quote": self.exchange.quote, "exchange.submit": self.exchange.submit, "exchange.cancel": self.exchange.cancel, "exchange.status": self.exchange.status}.get(action)
                if action.startswith("demand."):
                    handler = lambda connection, payload, actor, digest, timestamp: self.demands.dispatch(connection, payload, actor, digest, timestamp, action)
                if action.startswith("entity."):
                    handler = self.entities.handler(action)
                require(handler is not None, "action-not-supported")
                if action.startswith(("swap.", "bridge.", "entity.")):
                    require(self.request_version == "particle-currency-request-v2", "currency-protocol-upgrade-required", 426)
                if action == "transfer.prepare":
                    require(self.config.transfers_enabled, "transfers-disabled", 403)
                if action in ("compute.quote", "compute.heartbeat", "compute.reassign", "hosting.plan"):
                    require(self.config.compute_enabled, "compute-disabled", 403)
                result = handler(db, body["payload"], identity, request_digest, now)
                response = self._response(body["requestId"], result, now, response_ledger, request_digest=request_digest)
                # Regenerable QR matrices are presentation data, not durable payment receipts.
                if action not in TRANSIENT_REQUEST_ACTIONS:
                    db.execute("INSERT INTO currency_requests VALUES (?,?,?,?,?)", (owner, body["requestId"], request_digest, canonical(response), canonical(envelope)))
            if self.enable_read_replay and action in TRANSIENT_REQUEST_ACTIONS:
                self.read_replay.put(owner, body["requestId"], request_digest, body["expiresAt"], result, now)
            logger.debug("Settlement request exit action=%s elapsed_ms=%.2f", action, (time.perf_counter()-started)*1000)
            return response
        except SettlementError as error:
            logger.info("Settlement rejected action=%s code=%s", action, error.code)
            raise

    def public_supply_report(self, epoch=None, version=1):
        """The signed money report for a finished day, readable without a Passport."""
        now = self.clock()
        require(type(version) is int and version in (1, 2), "report-version-invalid")
        with self.store.transaction() as db:
            if version == 2:
                return self.supply.report_v2(db, epoch, now) if epoch is not None else self.supply.latest_v2(db, now)
            return self.supply.report(db, epoch, now) if epoch is not None else self.supply.latest(db, now)

    def _accept_identity(self, db, identity, *, persist=True):
        require(type(persist) is bool, "identity-persistence-invalid", 503)
        owner = identity["passportId"]
        row = db.execute("SELECT lineage FROM currency_identities WHERE passport_id=?", (owner,)).fetchone()
        if row:
            prior = json.loads(row[0])["events"]
            events = identity["lineage"]["events"]
            require(len(events) >= len(prior) and all(a["eventId"] == b["eventId"] for a, b in zip(prior, events)), "identity-stale-or-forked", 409)
        encoded = canonical(identity["lineage"])
        if persist and (row is None or row[0] != encoded):
            db.execute("INSERT INTO currency_identities VALUES (?,?,?,?) ON CONFLICT(passport_id) DO UPDATE SET head_id=excluded.head_id,lineage=excluded.lineage,revoked=excluded.revoked",
                       (owner, identity["headId"], encoded, int(identity["revoked"])))
        grant = identity.get("grant")
        if grant:
            require(db.execute("SELECT 1 FROM currency_revocations WHERE passport_id=? AND grant_id=?", (owner, grant["grantId"])).fetchone() is None, "device-grant-revoked", 401)

    # Only these transitions may change how much money exists; each is recorded and reported.
    MINT_KINDS = ("issuance.mint", "bridge.mint")
    BURN_KINDS = ("resources.settle", "compute.settle", "trust.forfeit", "bridge.burn")

    def _commit(self, db, kind, inputs, outputs, reference, now, genesis=False, genesis_asset=None, mint=None, burn=None):
        require((outputs or burn) and len(outputs) <= 128 and len(inputs) <= 128 and len(set(inputs)) == len(inputs), "transaction-shape-invalid")
        rows = []
        for output_id in inputs:
            row = db.execute("SELECT * FROM currency_outputs WHERE output_id=?", (output_id,)).fetchone()
            require(row is not None and row["spent_by"] is None, "output-already-spent", 409)
            rows.append(row)
        totals_in, totals_out = {}, {}
        for row in rows:
            totals_in[row["asset"]] = totals_in.get(row["asset"], 0) + row["amount"]
        for output in outputs:
            exact(output, {"owner", "amount", "escrowJob"}, {"asset"})
            asset_id = identifier(output.get("asset", self.config.asset["id"]))
            passport_id(output["owner"])
            totals_out[asset_id] = totals_out.get(asset_id, 0) + units(output["amount"])
        if genesis_asset is not None:
            record = next((item for item in (self.config.prs or {}).get("assets", []) if item["manifest"]["id"] == genesis_asset), None)
            require(kind == "asset.initialize" and not rows and record is not None and db.execute("SELECT 1 FROM prs_assets WHERE id=?", (genesis_asset,)).fetchone() is None, "asset-initialization-forbidden")
            expected = [{"owner": item["passportId"], "amount": item["amount"], "asset": genesis_asset, "escrowJob": None} for item in record["allocations"]]
            require(outputs == expected, "asset-initialization-allocation-mismatch")
        elif genesis:
            require(not rows and kind == "genesis" and totals_out == {self.config.asset["id"]: units(self.config.genesis_amount)}, "value-not-conserved")
        elif mint is not None:
            require(kind in self.MINT_KINDS and not rows and mint and all(type(value) is int and value > 0 for value in mint.values()) and totals_out == mint, "issuance-mint-invalid")
            require(all(self.assets.supply(db, asset_id) + amount <= 2**63 - 1 for asset_id, amount in mint.items()), "supply-overflow")
        else:
            burned = burn or {}
            require(not burned or (kind in self.BURN_KINDS and all(type(value) is int and value > 0 for value in burned.values())), "burn-invalid")
            require(all(totals_in.get(asset_id, 0) == totals_out.get(asset_id, 0) + burned.get(asset_id, 0)
                        for asset_id in {*totals_in, *totals_out, *burned}), "value-not-conserved")
            for asset_id, amount in totals_out.items():
                require(amount <= self.assets.supply(db, asset_id), "supply-overflow")
        multi_asset = any(asset_id != self.config.asset["id"] for asset_id in totals_out)
        material = {"networkId": self.config.network_id, "kind": kind, "reference": reference, "inputs": inputs, "outputs": outputs}
        transaction_id = content_id(material, "particle-currency.transaction", "particle-currency-transaction-v2" if multi_asset else "particle-currency-transaction-v1")
        sequence = db.execute("SELECT COALESCE(MAX(sequence),0)+1 FROM currency_transactions").fetchone()[0]
        created = [{**output, "outputId": transaction_id + "/" + str(index), "asset": output.get("asset", self.config.asset["id"])} for index, output in enumerate(outputs)]
        modern_receipt = self.request_version == "particle-currency-request-v2"
        receipt_body = {"format": "particle-currency-ledger-receipt-v3" if modern_receipt else "particle-currency-ledger-receipt-v2" if multi_asset else "particle-currency-ledger-receipt-v1", "networkId": self.config.network_id,
                        "transactionId": transaction_id, "sequence": str(sequence), "kind": kind,
                        "createdAt": now, "reference": reference, "inputs": inputs, "outputs": created}
        if modern_receipt:
            receipt_body["ledgerId"] = self.ledger_id
        if mint:
            receipt_body["minted"] = {asset_id: str(amount) for asset_id, amount in sorted(mint.items())}
        if burn:
            receipt_body["burned"] = {asset_id: str(amount) for asset_id, amount in sorted(burn.items())}
        receipt = self._signed_record(receipt_body, "particle-currency.receipt.signature")
        encoded = canonical(receipt)
        db.execute("INSERT INTO currency_transactions(sequence,transaction_id,kind,created_at,receipt) VALUES (?,?,?,?,?)", (sequence, transaction_id, kind, now, encoded))
        for row in rows:
            changed = db.execute("UPDATE currency_outputs SET spent_by=? WHERE output_id=? AND spent_by IS NULL", (transaction_id, row["output_id"])).rowcount
            require(changed == 1, "output-already-spent", 409)
        for output in created:
            passport_id(output["owner"])
            db.execute("INSERT INTO currency_outputs(output_id,transaction_id,owner,amount,asset,escrow_job) VALUES (?,?,?,?,?,?)",
                       (output["outputId"], transaction_id, output["owner"], units(output["amount"]), output["asset"], output["escrowJob"]))
        for asset_id in sorted({*(mint or {}), *(burn or {})}):
            db.execute("INSERT INTO currency_supply_changes VALUES (?,?,?,?,?)", (transaction_id, asset_id, (mint or {}).get(asset_id, 0), (burn or {}).get(asset_id, 0), now))
        db.execute("INSERT INTO currency_outbox(transaction_id,payload) VALUES (?,?)", (transaction_id, encoded))
        logger.debug("Settlement value transition kind=%s transaction=%s inputs=%d outputs=%d", kind, transaction_id, len(inputs), len(outputs))
        return receipt

    def _select(self, db, owner, amount, asset_id=None):
        asset_id = self.assets.get(db, asset_id)["id"]
        rows = db.execute("SELECT output_id,amount FROM currency_outputs WHERE owner=? AND asset=? AND spent_by IS NULL AND escrow_job IS NULL ORDER BY amount DESC,output_id LIMIT 128", (owner, asset_id)).fetchall()
        chosen, total = [], 0
        for row in rows:
            chosen.append(row["output_id"]); total += row["amount"]
            if total >= amount:
                return chosen, total - amount
        raise SettlementError("insufficient-spendable-funds", 409)

    def _receipt(self, db, transaction_id):
        return json.loads(db.execute("SELECT receipt FROM currency_transactions WHERE transaction_id=?", (transaction_id,)).fetchone()[0])

    def _snapshot(self, db, payload, identity, reference, now):
        exact(payload, set(), {"assetId"})
        asset = self.assets.get(db, payload.get("assetId"))
        owner = identity["passportId"]
        totals = db.execute("""SELECT COALESCE(sum(CASE WHEN escrow_job IS NULL THEN amount ELSE 0 END),0),
            COALESCE(sum(CASE WHEN escrow_job IS NOT NULL THEN amount ELSE 0 END),0)
            FROM currency_outputs WHERE owner=? AND asset=? AND spent_by IS NULL""", (owner, asset["id"])).fetchone()
        available, escrowed = totals
        rows = db.execute("SELECT output_id,amount FROM currency_outputs WHERE owner=? AND asset=? AND spent_by IS NULL AND escrow_job IS NULL ORDER BY output_id LIMIT 128", (owner, asset["id"])).fetchall()
        pending_by_asset = {}
        for active in db.execute("SELECT spec FROM currency_jobs WHERE state IN ('funded','disputed')"):
            terms = json.loads(active[0]); spec = terms["job"]
            settlement_asset = terms.get("settlementAssetId", self.config.asset["id"])
            reward = 0
            if spec["workerPassportId"] == owner:
                reward += units(terms["workerAmount"])
            if owner in spec["verifierPassportIds"]:
                reward += units(terms.get("verifierAmounts", [terms.get("verifierAmount")]*2)[spec["verifierPassportIds"].index(owner)])
            pending_by_asset[settlement_asset] = pending_by_asset.get(settlement_asset, 0) + reward
        balance_rows = db.execute("""SELECT a.id,a.manifest,
            COALESCE(sum(CASE WHEN o.escrow_job IS NULL THEN o.amount ELSE 0 END),0) AS available,
            COALESCE(sum(CASE WHEN o.escrow_job IS NOT NULL THEN o.amount ELSE 0 END),0) AS escrowed
            FROM (SELECT id,manifest FROM prs_assets UNION ALL SELECT id,manifest FROM currency_backed_assets) a
            LEFT JOIN currency_outputs o ON o.asset=a.id AND o.owner=? AND o.spent_by IS NULL
            GROUP BY a.id ORDER BY a.id LIMIT 65""", (owner,)).fetchall()
        balances = [{"asset": self.assets.describe(db, json.loads(row["manifest"])), "available": str(row["available"]),
                     "escrowed": str(row["escrowed"]), "pending": str(pending_by_asset.get(row["id"], 0))}
                    for row in balance_rows[:64]]
        contributions, truncated = self._wallet_contributions(db, owner)
        return {"passportId": owner, "asset": self.assets.describe(db, asset), "available": str(available), "pending": str(pending_by_asset.get(asset["id"], 0)), "escrowed": str(escrowed),
                "outputs": [{"outputId": row["output_id"], "amount": str(row["amount"])} for row in rows],
                "identityHeadId": identity["headId"], "contributions": contributions,
                "contributionsTruncated": truncated, "balances": balances, "balancesTruncated": len(balance_rows) > 64}

    def _wallet_contributions(self, db, owner):
        """Read-only earnings/status view, including work awaiting other votes.

        Assignment polling intentionally drops work after the operator responds;
        it cannot represent the operator's still-pending payment. Return only
        bounded account-scoped metadata here, never workload inputs or evidence.
        """
        rows = db.execute("""SELECT j.*, (SELECT count(*) FROM currency_evidence e WHERE e.job_id=j.id) AS evidence_count,
            (SELECT COALESCE(sum(o.amount),0) FROM currency_outputs o WHERE o.escrow_job=j.id AND o.spent_by IS NULL) AS reserved_amount
            FROM currency_jobs j WHERE j.owner=? OR j.worker=?
                OR json_extract(j.spec,'$.job.verifierPassportIds[0]')=?
                OR json_extract(j.spec,'$.job.verifierPassportIds[1]')=?
            ORDER BY CASE WHEN j.state IN ('funded','disputed','cancelled') THEN 0 ELSE 1 END, j.rowid DESC LIMIT 26""",
                          (owner, owner, owner, owner)).fetchall()
        contributions, manifests = [], {}
        for row in rows[:25]:
            terms = json.loads(row["spec"])
            spec = terms["job"]
            asset_id = terms.get("settlementAssetId", self.config.asset["id"])
            if asset_id not in manifests:
                manifests[asset_id] = self.assets.get(db, asset_id)
            role, reward = "requester", 0
            if row["worker"] == owner:
                role, reward = "worker", units(terms["workerAmount"])
            elif owner in spec["verifierPassportIds"]:
                role = "verifier"
                reward = units(terms.get("verifierAmounts", [terms.get("verifierAmount")] * 2)[spec["verifierPassportIds"].index(owner)])
            contributions.append({"jobId": row["id"], "jobSystem": "resources" if terms.get("resourceClassId") else "compute",
                "role": role, "state": row["state"], "assetId": asset_id, "asset": manifests[asset_id],
                "amountToEarn": str(reward if row["state"] in ("funded", "disputed") else 0),
                "earnedAmount": str(reward if row["state"] == "settled" else 0),
                "reservedAmount": str(row["reserved_amount"] if role == "requester" else 0),
                "fundedAmount": terms["totalAmount"], "evidenceCount": row["evidence_count"], "requiredEvidence": 2,
                "resultSubmitted": row["result"] is not None, "deadline": row["deadline"], "refundAt": row["refund_at"]})
        return contributions, len(rows) > 25

    def _activity(self, db, payload, identity, reference, now, use_outbox=False):
        exact(payload, set(), {"cursor", "limit"})
        cursor = units(payload.get("cursor", "0"), allow_zero=True)
        limit = integer(payload.get("limit", 25), 1, 100)
        source = "SELECT t.sequence,n.payload AS receipt FROM currency_transactions t JOIN currency_outbox n ON n.transaction_id=t.transaction_id" if use_outbox else "SELECT t.sequence,t.receipt FROM currency_transactions t"
        rows = db.execute(source + " WHERE t.sequence>? AND EXISTS (SELECT 1 FROM currency_outputs o WHERE o.owner=? AND (o.transaction_id=t.transaction_id OR o.spent_by=t.transaction_id)) ORDER BY t.sequence LIMIT ?", (cursor, identity["passportId"], limit + 1)).fetchall()
        page, items, summaries = [], [], {}
        for row in rows[:limit]:
            receipt = json.loads(row["receipt"])
            transaction_id = receipt["body"]["transactionId"]
            summary = self._activity_summary(db, receipt, identity["passportId"]) if not use_outbox else None
            next_summaries = {**summaries, transaction_id: summary} if summary else summaries
            # Bound the authenticated presentation metadata as well as receipts.
            # Receipt bodies and signatures remain byte-for-byte unchanged.
            candidate = {"items": items + [receipt], "summaries": next_summaries}
            if len(canonical(candidate).encode("utf-8")) > 210000:
                break
            page.append(row); items.append(receipt); summaries = next_summaries
        return {"items": items, "summaries": summaries,
                "nextCursor": str(page[-1]["sequence"]) if page and len(rows) > len(page) else None}

    def _activity_summary(self, db, receipt, owner):
        """Account-specific deltas, using retained input rows rather than change.

        This metadata is authenticated by the enclosing wallet response; it is
        deliberately outside the strict V1/V2 receipt contracts. Historical
        outputs remain useful here even after later transactions spend them.
        """
        body = receipt["body"]
        transaction_id = body["transactionId"]
        changes = {}
        output_ids = [*body["inputs"], *(output["outputId"] for output in body["outputs"])]
        # At most 128 inputs plus 128 outputs, all indexed primary-key lookups.
        # Avoid scanning the growing ledger for each activity row.
        rows = db.execute("SELECT output_id,owner,asset,amount,escrow_job,transaction_id,spent_by FROM currency_outputs WHERE output_id IN ("
                          + ",".join("?" for _ in output_ids) + ")", output_ids).fetchall()
        input_ids = set(body["inputs"])
        require(len(rows) == len(output_ids) and all(
            row["spent_by"] == transaction_id if row["output_id"] in input_ids else row["transaction_id"] == transaction_id
            for row in rows), "activity-ledger-incomplete", 503)
        owner_totals, job_ids = {}, set()
        for row in rows:
            direction = (1 if row["transaction_id"] == transaction_id else 0) - (1 if row["spent_by"] == transaction_id else 0)
            owner_totals[row["owner"]] = owner_totals.get(row["owner"], 0) + direction * row["amount"]
            if row["escrow_job"] and not row["escrow_job"].startswith("exchange:"):
                job_ids.add(row["escrow_job"])
            if row["owner"] != owner:
                continue
            delta = changes.setdefault(row["asset"], {"availableDelta": 0, "reservedDelta": 0})
            field = "availableDelta" if row["escrow_job"] is None else "reservedDelta"
            delta[field] += direction * row["amount"]
        counterparties = []
        # Only single-asset transfers/settlements have defensible direct peers.
        # Exchange routes can contain several makers and asset amounts cannot
        # be added into a meaningful cross-currency sender/recipient total.
        if body["kind"] in ("transfer", "compute.settle", "resources.settle"):
            own_total = owner_totals.get(owner, 0)
            for peer, total in sorted(owner_totals.items()):
                if peer != owner and own_total * total < 0:
                    counterparties.append({"passportId": peer, "role": "recipient" if total > 0 else "sender"})
        summary = {"transactionId": transaction_id, "passportId": owner,
                   "kind": body["kind"], "reference": body["reference"], "status": "confirmed",
                   "changes": [{"assetId": asset, **{key: str(value) for key, value in delta.items()},
                                "totalDelta": str(delta["availableDelta"] + delta["reservedDelta"])}
                               for asset, delta in sorted(changes.items())],
                   "counterparties": counterparties}
        if len(job_ids) == 1 and body["kind"].startswith(("compute.", "resources.")):
            summary["jobId"] = next(iter(job_ids))
        return summary

    def _events(self, db, payload, identity, reference, now):
        page = self._activity(db, payload, identity, reference, now, use_outbox=True)
        events = [{"eventId": receipt["body"]["transactionId"], "sequence": receipt["body"]["sequence"], "receipt": receipt} for receipt in page["items"]]
        return {"events": events, "nextCursor": events[-1]["sequence"] if events else payload.get("cursor", "0")}

    def _operation(self, db, payload, identity, reference, now):
        exact(payload, {"requestId"}, {"originalRequest"})
        request_id = identifier(payload["requestId"])
        original = payload.get("originalRequest")
        if original is not None:
            require(type(original) is dict and type(original.get("body")) is dict, "operation-original-invalid")
            issued = integer(original["body"].get("issuedAt"))
            require(issued <= now, "operation-original-future")
            # Historical proof is checked at issuance so an expired grant or
            # rotated Passport can still reconcile its committed operation.
            # It still requires valid lineage, signatures and action scope.
            body, original_identity = self.authenticate_request(original, issued, allow_history=True)
            require(body["requestId"] == request_id and original_identity["passportId"] == identity["passportId"], "operation-owner-mismatch", 403)
        row = db.execute("SELECT request_digest,response,request_envelope FROM currency_requests WHERE passport_id=? AND request_id=?", (identity["passportId"], request_id)).fetchone()
        if row:
            if original is not None:
                require(row["request_digest"] == content_id(body, "particle-currency.request", body["format"]), "request-id-conflict", 409)
            result = json.loads(row["response"])["body"]["result"]
            action = json.loads(row["request_envelope"])["body"]["action"]
            state = "not-committed" if result.get("error", {}).get("code") == "operation-expired-uncommitted" else "committed"
            return {"state": state, "requestId": request_id, "action": action, "result": result}
        if original is None:
            return {"state": "not-found", "requestId": request_id}
        if body["expiresAt"] > now:
            return {"state": "not-found", "requestId": request_id}
        result = {"error": {"code": "operation-expired-uncommitted", "message": "Original operation expired without committing."}}
        response = self._response(request_id, result, now,
                                   self.ledger_id if body.get("ledgerId") else None, network_id=body["networkId"],
                                   request_digest=content_id(body, "particle-currency.request", body["format"]))
        if hasattr(self.store, "admit_growth"):
            self.store.admit_growth(db, recovery=False)
        db.execute("INSERT INTO currency_requests VALUES (?,?,?,?,?)", (identity["passportId"], request_id, content_id(body, "particle-currency.request", body["format"]), canonical(response), canonical(original)))
        return {"state": "not-committed", "requestId": request_id, "action": body["action"], "reason": "request-expired"}

    def _resource_quote_slots(self, db, owner):
        return db.execute("SELECT count(*) FROM prs_capacity_reservations r JOIN prs_resource_quotes q ON q.id=r.quote_id WHERE r.owner=? AND q.state='open'", (owner,)).fetchone()[0]

    def _consent_record_current(self, db, owner, record, now):
        row = db.execute("SELECT head_id,revoked FROM currency_identities WHERE passport_id=?", (owner,)).fetchone()
        if row is None or row["revoked"] or row["head_id"] != record.get("identityHeadId"):
            return False
        grant_id = record.get("grantId")
        if grant_id and db.execute("SELECT 1 FROM currency_revocations WHERE passport_id=? AND grant_id=?", (owner, grant_id)).fetchone():
            return False
        return record.get("grantExpiresAt") is None or now < record["grantExpiresAt"]

    def _identity_update(self, db, payload, identity, reference, now):
        exact(payload, set(), {"deviceRevocations"})
        records = payload.get("deviceRevocations", [])
        require(type(records) is list and len(records) <= 128, "revocations-invalid")
        for record in records:
            exact(record, {"format", "passportId", "grantId", "deviceId", "reason", "revokedAt", "issuer", "revocationId", "signatureHex"})
            verify_passport_record(record, "revocationId", "realm-device-revocation-v1")
            require(record["passportId"] == identity["passportId"] and record["issuer"]["publicKeyHex"] == identity["headKey"]["publicKeyHex"], "revocation-issuer-invalid", 401)
            digest_id(record["grantId"]); integer(record["revokedAt"])
            require(record["revokedAt"] <= now and type(record["reason"]) is str and len(record["reason"]) <= 1024, "revocation-invalid")
            db.execute("INSERT INTO currency_revocations VALUES (?,?,?) ON CONFLICT(passport_id,grant_id) DO NOTHING", (record["grantId"], identity["passportId"], canonical(record)))
        return {"passportId": identity["passportId"], "identityHeadId": identity["headId"], "revoked": identity["revoked"], "deviceRevocations": len(records)}

    def _prepare(self, db, payload, identity, reference, now):
        exact(payload, {"recipientPassportId", "amount"}, {"assetId"})
        asset = self.assets.get(db, payload.get("assetId"))["id"]
        recipient = passport_id(payload["recipientPassportId"])
        amount = units(payload["amount"])
        owner = identity["passportId"]
        pricing = self.pricing.quote(db, "transfer", asset, amount)
        modern = self.request_version != REQUEST_FORMAT
        if modern:
            inputs, outputs = [], [{"owner": recipient, "amount": str(amount), "asset": asset, "escrowJob": None}]
            for debit in pricing["maximumDebit"]:
                debit_asset = debit["asset"]["assetId"]
                selected, change = self._select(db, owner, units(debit["amount"]), debit_asset)
                inputs.extend(selected)
                if change:
                    outputs.append({"owner": owner, "amount": str(change), "asset": debit_asset, "escrowJob": None})
            outputs.extend({"owner": fee["recipientPassportId"], "amount": fee["amount"],
                            "asset": fee["asset"]["assetId"], "escrowJob": None} for fee in pricing["fees"])
            require(len(inputs) <= 128 and len(outputs) <= 128, "transaction-shape-invalid")
        else:
            inputs, change = self._select(db, owner, amount, asset)
            outputs = [{"owner": recipient, "amount": str(amount), "escrowJob": None}]
            if change:
                outputs.append({"owner": owner, "amount": str(change), "escrowJob": None})
            if asset != self.config.asset["id"]:
                outputs = [{**output, "asset": asset} for output in outputs]
        plan = {"owner": owner, "identityHeadId": identity["headId"], "recipientPassportId": recipient, "amount": str(amount),
                "inputs": inputs, "outputs": outputs, "expiresAt": now + 60000, "reference": reference}
        if modern:
            plan.update(pricing)
        plan_id = content_id(plan, "particle-currency.transfer-preparation", "particle-currency-transfer-preparation-v2" if modern else "particle-currency-transfer-preparation-v1")
        db.execute("INSERT INTO currency_preparations VALUES (?,?,?,?,?,NULL)", (plan_id, owner, identity["headId"], plan["expiresAt"], canonical(plan)))
        return {"preparedTransferId": plan_id, "assetId": asset, **{key: plan[key] for key in ("recipientPassportId", "amount", "inputs", "outputs", "expiresAt")}, **(pricing if modern else {})}

    def _transfer(self, db, payload, identity, reference, now):
        exact(payload, {"preparedTransferId"}); digest_id(payload["preparedTransferId"])
        row = db.execute("SELECT * FROM currency_preparations WHERE id=?", (payload["preparedTransferId"],)).fetchone()
        require(row is not None and row["owner"] == identity["passportId"] and row["identity_head"] == identity["headId"], "preparation-not-authorized", 403)
        plan = json.loads(row["body"])
        require(plan.get("networkId", self.config.network_id) == self.request_network
                and plan.get("ledgerId", self.ledger_id) == self.ledger_id, "preparation-network-mismatch", 403)
        if row["transaction_id"]:
            return {"transactionId": row["transaction_id"], "receipt": self._receipt(db, row["transaction_id"])}
        require(self.config.transfers_enabled, "transfers-disabled", 403)
        require(now < row["expires_at"], "preparation-expired", 409)
        for input_id in plan["inputs"]:
            output = db.execute("SELECT owner,escrow_job FROM currency_outputs WHERE output_id=?", (input_id,)).fetchone()
            require(output and output["owner"] == identity["passportId"] and output["escrow_job"] is None, "input-not-authorized", 403)
        receipt = self._commit(db, "transfer", plan["inputs"], plan["outputs"], payload["preparedTransferId"], now)
        transaction_id = receipt["body"]["transactionId"]
        self.pricing.record(db, transaction_id, plan.get("fees", []))
        db.execute("UPDATE currency_preparations SET transaction_id=? WHERE id=?", (transaction_id, payload["preparedTransferId"]))
        return {"transactionId": transaction_id, "receipt": receipt}

    def _operator(self, owner):
        return self.operators.get(owner, {"operatorId": "unadmitted:" + owner, "roles": []})

    def _heartbeat(self, db, payload, identity, reference, now):
        exact(payload, {"modes", "workloadKinds", "expiresAt"}, {"region", "capabilities", "transportPeerId"})
        require(identity["passportId"] in self.operators, "operator-not-admitted", 403)
        from .hosting import host_region
        from .resources import node_capabilities
        if "region" in payload:
            host_region(payload["region"])
        if "capabilities" in payload:
            node_capabilities(payload["capabilities"])
        if "transportPeerId" in payload:
            identifier(payload["transportPeerId"])
        modes, kinds = payload["modes"], payload["workloadKinds"]
        require(type(modes) is list and all(type(item) is str for item in modes) and len(modes) == len(set(modes)) and set(modes) <= set(self.config.policy["modes"]), "heartbeat-modes-invalid")
        require(type(kinds) is list and all(type(item) is str for item in kinds) and len(kinds) == len(set(kinds)) and set(kinds) <= {"blast-scalar-v1", "rigid-reset-v1", "realm-host-live-v1"}, "heartbeat-workloads-invalid")
        integer(payload["expiresAt"])
        require(now < payload["expiresAt"] <= now + self.config.policy["maximumHeartbeatMs"], "heartbeat-expiry-invalid")
        db.execute("INSERT INTO currency_heartbeats VALUES (?,?,?) ON CONFLICT(passport_id) DO UPDATE SET expires_at=excluded.expires_at,body=excluded.body", (identity["passportId"], payload["expiresAt"], canonical(payload)))
        return {"accepted": True, "expiresAt": payload["expiresAt"]}

    def _consenting(self, db, owner, mode, now, kind="blast-scalar-v1"):
        row = db.execute("SELECT h.body FROM currency_heartbeats h JOIN currency_identities i ON i.passport_id=h.passport_id WHERE h.passport_id=? AND h.expires_at>? AND i.revoked=0", (owner, now)).fetchone()
        if not row:
            return False
        value = json.loads(row[0])
        return mode in value["modes"] and kind in value["workloadKinds"]

    def _lease_host(self, db, item, mode, now, latency_limit, selection, records):
        """Extra checks for a live lease host; returns a sort key, or None when it cannot host."""
        row = db.execute("SELECT body FROM currency_heartbeats WHERE passport_id=? AND expires_at>?", (item["passportId"], now)).fetchone()
        body = json.loads(row[0]) if row else {}
        if (body.get("capabilities") or {}).get("pressure") == "critical":
            return None
        latency = item["measuredLatencyMs"]
        if selection["latencies"] is not None:
            if item["passportId"] not in selection["latencies"]:
                return None
            latency = selection["latencies"][item["passportId"]]
            if latency > latency_limit:
                return None
        trust = (self.config.prs or {}).get("trust")
        if trust is not None:
            record = records.setdefault(item["operatorId"], self.resources.track_record(db, item["operatorId"], now))
            if record["strikes"]:
                return None
            if record["settled"] < trust["probationJobs"] and (units(self.config.policy["modes"][mode]["workerAmount"]) > units(trust["probationMaximumWorkerAmount"])
                                                               or record["active"] >= trust["probationConcurrentJobs"]):
                return None
        return (0 if selection["region"] is None or body.get("region") == selection["region"] else 1, latency)

    def _choose_participants(self, db, owner, mode, kind, now, exclude=(), exclude_job_id=None, maximum_latency=None, verification_policy=None, selection=None):
        active_jobs = [json.loads(row["spec"])["job"] for row in db.execute("SELECT id,spec FROM currency_jobs WHERE state IN ('funded','disputed')").fetchall() if row["id"] != exclude_job_id]
        latency_limit = self.config.policy["modes"][mode]["maximumLatencyMs"]
        if maximum_latency is not None:
            latency_limit = min(latency_limit, maximum_latency)
        eligible = [item for _, item in sorted(self.operators.items())
                    if item["passportId"] not in exclude and item["qualified"]
                    and item["measuredLatencyMs"] <= latency_limit
                    and sum(item["passportId"] in [job["workerPassportId"], *job["verifierPassportIds"]] for job in active_jobs) + self._resource_quote_slots(db, item["passportId"]) < item["capacitySlots"]
                    and self._consenting(db, item["passportId"], mode, now, kind)]
        eligible.sort(key=lambda item: (item["measuredLatencyMs"], sum(item["passportId"] in [job["workerPassportId"], *job["verifierPassportIds"]] for job in active_jobs), item["passportId"]))
        requester_operator = self._operator(owner)["operatorId"]
        workers = eligible
        if selection is not None:
            records, keyed = {}, []
            for index, item in enumerate(eligible):
                key = self._lease_host(db, item, mode, now, latency_limit, selection, records) if "worker" in item["roles"] else None
                if key is not None:
                    keyed.append((key, index, item))
            workers = [item for _, _, item in sorted(keyed, key=lambda entry: entry[:2])]
        for worker in workers:
            if "worker" not in worker["roles"] or worker["operatorId"] == requester_operator or worker["passportId"] == owner:
                continue
            validators = select_verifiers(eligible, {requester_operator, worker["operatorId"]}, verification_policy)
            if validators:
                return worker, validators
        raise SettlementError("independent-capacity-unavailable", 409)

    def _quote(self, db, payload, identity, reference, now):
        exact(payload, {"applicationId", "accordTaskId", "demandId", "mode", "workloadKind", "inputCanonical", "inputDigest", "runtimeManifestDigest", "checkpointDigest"}, {"sessionId", "tickStart", "tickEnd", "region", "hostLatencies"})
        identifier(payload["applicationId"]); identifier(payload["demandId"]); digest_id(payload["accordTaskId"])
        mode = payload["mode"]
        require(type(mode) is str and mode in self.config.policy["modes"], "mode-not-enabled", 403)
        selection = None
        if mode == "batch":
            require(not any(key in payload for key in ("sessionId", "tickStart", "tickEnd", "region", "hostLatencies")), "batch-live-fields-invalid")
        else:
            require(all(key in payload for key in ("sessionId", "tickStart", "tickEnd")), "live-fields-required")
            identifier(payload["sessionId"])
            require(units(payload["tickStart"], allow_zero=True) < units(payload["tickEnd"]), "tick-range-invalid")
            if self.config.policy.get("leases") is not None:
                from .hosting import host_selection
                selection = host_selection(payload)
            else:
                require("region" not in payload and "hostLatencies" not in payload, "hosting-leases-disabled")
        # Host measurements choose the host; they never enter the job other participants see.
        payload = {key: value for key, value in payload.items() if key not in ("region", "hostLatencies")}
        owner = identity["passportId"]
        application = next((item for item in self.config.policy["applications"] if item["applicationId"] == payload["applicationId"]), None)
        require(application is not None and owner in application["requesterPassportIds"] and payload["accordTaskId"] in application["accordTaskIds"], "application-demand-not-authorized", 403)
        self.demands.guard_quote(db, payload, identity, now)
        self.exchange.guard_quote_rate(db, owner, reference, now)
        require(self.exchange.open_count(db, "currency_quotes", owner, now) < self.config.policy["maximumPendingJobs"], "pending-compute-quote-limit", 409)
        validate_input(payload, self.config.policy)
        verification_policy = effective_verification_policy(self.config)
        used = db.execute("SELECT job_id FROM currency_demands WHERE owner=? AND application_id=? AND demand_id=?", (owner, payload["applicationId"], payload["demandId"])).fetchone()
        require(used is None, "demand-already-funded", 409)
        profile = self.config.policy.get("hostingProfiles", {}).get(payload["runtimeManifestDigest"], {})
        worker, validators = self._choose_participants(db, owner, mode, payload["workloadKind"], now, maximum_latency=profile.get("maximumLatencyMs"), verification_policy=verification_policy, selection=selection)
        from .service_pricing import compute_price, service_quote_binding
        price = compute_price(self.pricing, db, mode)
        total = units(price["workerAmount"]) + 2 * units(price["verifierAmount"])
        pins = {}
        total += self.issuance.pin(pins, self.config.asset["id"], total)
        require(total <= 2**63 - 1, "price-overflow")
        self.demands.require_quote_funds(db, identity, self.config.asset["id"], total, now)
        terms = {"format": "particle-accord-economic-terms-v1", "owner": owner, "identityHeadId": identity["headId"], "policyId": self.config.policy_id,
                 "totalAmount": str(total), "workerAmount": price["workerAmount"], "verifierAmount": price["verifierAmount"],
                 "expiresAt": now + price["quoteTtlMs"], "reference": reference,
                 "assignmentDurationMs": price["deadlineMs"],
                 "maximumInputBytes": self.config.policy["maximumInputBytes"],
                 "requesterOperatorId": self._operator(owner)["operatorId"],
                 "verificationPolicy": verification_policy,
                 "admissions": [worker, *validators],
                 "job": {**payload, "assignmentEpoch": "1", "workerPassportId": worker["passportId"],
                         "verifierPassportIds": [item["passportId"] for item in validators],
                         "deadline": now + price["quoteTtlMs"] + price["deadlineMs"],
                         "refundAt": now + price["quoteTtlMs"] + price["deadlineMs"] + price["refundDelayMs"]}}
        terms.update(pins)
        binding = service_quote_binding(self.pricing, db, self.config.asset["id"], total)
        if binding:
            terms.update(binding)
            terms.update(paymentAssetId=self.config.asset["id"], settlementAssetId=self.config.asset["id"], maximumCharge=str(total))
        if identity.get("_demandBudget"):
            terms["demandBudget"] = identity["_demandBudget"]
        if self.config.policy.get("evidencePolicy") is not None:
            terms["evidencePolicy"] = self.evidence.pin_policy(self.config.policy["evidencePolicy"], terms["job"])
        quote_id = content_id(terms, "particle-currency.quote", "particle-currency-quote-v1")
        terms["job"]["jobId"] = content_id(quote_id, "particle-currency.job", "particle-currency-job-v1")
        db.execute("INSERT INTO currency_quotes(id,owner,expires_at,body) VALUES (?,?,?,?)", (quote_id, owner, terms["expiresAt"], canonical(terms)))
        return {"quoteId": quote_id, **{key: terms[key] for key in ("totalAmount", "workerAmount", "verifierAmount", "expiresAt", "job", "feeAmount",
            "networkId", "ledgerId", "policyRevision", "fees", "maximumDebit", "paymentAssetId", "settlementAssetId", "maximumCharge") if key in terms}}

    def _fund(self, db, payload, identity, reference, now):
        exact(payload, {"quoteId"}); digest_id(payload["quoteId"])
        row = db.execute("SELECT * FROM currency_quotes WHERE id=?", (payload["quoteId"],)).fetchone()
        require(row is not None and row["owner"] == identity["passportId"], "quote-not-authorized", 403)
        terms = json.loads(row["body"]); spec = terms["job"]
        from .service_pricing import require_service_quote_scope
        require_service_quote_scope(self, terms)
        if row["job_id"]:
            spec = json.loads(db.execute("SELECT spec FROM currency_jobs WHERE id=?", (row["job_id"],)).fetchone()[0])["job"]
            return {"job": spec, "receipt": self._receipt(db, self._funding_id(db, spec["jobId"]))}
        require(self.config.compute_enabled, "compute-disabled", 403)
        require(now < row["expires_at"] and terms["identityHeadId"] == identity["headId"] and terms["policyId"] == self.config.policy_id, "quote-expired-or-policy-changed", 409)
        verification_policy = effective_verification_policy(self.config)
        require("verificationPolicy" in terms and terms["verificationPolicy"] == verification_policy, "verification-policy-changed", 409)
        verify_auditor_quorum(verification_policy,
            [self._operator(participant) for participant in spec["verifierPassportIds"]],
            terms["requesterOperatorId"], self._operator(spec["workerPassportId"])["operatorId"])
        owner = identity["passportId"]
        require(db.execute("SELECT count(*) FROM currency_jobs WHERE owner=? AND state IN ('funded','disputed','cancelled')", (owner,)).fetchone()[0] < self.config.policy["maximumPendingJobs"], "pending-job-limit", 409)
        require(db.execute("SELECT 1 FROM currency_demands WHERE owner=? AND application_id=? AND demand_id=?", (owner, spec["applicationId"], spec["demandId"])).fetchone() is None, "demand-already-funded", 409)
        if (self.config.prs or {}).get("resourcesEnabled") and spec["workloadKind"] == "blast-scalar-v1":
            require(db.execute("SELECT 1 FROM prs_work_claims WHERE owner=? AND application_id=? AND task_id=? AND input_digest=?", (owner, spec["applicationId"], spec["accordTaskId"], spec["inputDigest"])).fetchone() is None, "resource-work-already-funded", 409)
        require(all(self._consenting(db, participant, spec["mode"], now, spec["workloadKind"]) for participant in [spec["workerPassportId"], *spec["verifierPassportIds"]]), "participant-consent-expired", 409)
        for participant in terms["admissions"]:
            admitted = db.execute("SELECT admitted,operator_id FROM currency_admissions WHERE passport_id=?", (participant["passportId"],)).fetchone()
            current = self._operator(participant["passportId"])
            role = "worker" if participant["passportId"] == spec["workerPassportId"] else "validator"
            require(admitted is not None and admitted["admitted"]
                    and admitted["operator_id"] == participant["operatorId"] == current["operatorId"]
                    and role in current["roles"], "participant-not-admitted", 409)
            active = [json.loads(item[0])["job"] for item in db.execute("SELECT spec FROM currency_jobs WHERE state IN ('funded','disputed')").fetchall()]
            require(sum(participant["passportId"] in [item["workerPassportId"], *item["verifierPassportIds"]] for item in active) + self._resource_quote_slots(db, participant["passportId"]) < participant["capacitySlots"], "participant-capacity-exhausted", 409)
        if spec["mode"] != "batch":
            from .hosting import live_resource_id
            resource = live_resource_id(spec)
            overlapping = db.execute("SELECT 1 FROM currency_intervals WHERE owner=? AND session_id=? AND resource_id=? AND tick_start<? AND tick_end>?", (owner, spec["sessionId"], resource, units(spec["tickEnd"]), units(spec["tickStart"], allow_zero=True))).fetchone()
            require(overlapping is None, "payable-interval-already-funded", 409)
        inputs, change, change_escrow = self.demands.funding_inputs(db, identity, terms, row["id"], now)
        outputs = [{"owner": owner, "amount": terms["totalAmount"], "escrowJob": spec["jobId"]}]
        if change:
            outputs.append({"owner": owner, "amount": str(change), "escrowJob": change_escrow})
        receipt = self._commit(db, "compute.fund", inputs, outputs, payload["quoteId"], now)
        leases = self.config.policy.get("leases")
        if spec["mode"] != "batch" and leases is not None:
            spec["acceptBy"] = now + leases["acceptTtlMs"]
        db.execute("INSERT INTO currency_jobs(id,owner,worker,state,deadline,refund_at,spec) VALUES (?,?,?,'funded',?,?,?)", (spec["jobId"], owner, spec["workerPassportId"], spec["deadline"], spec.get("acceptBy", spec["refundAt"]), canonical(terms)))
        self.demands.funded(db, terms, row["id"], spec["jobId"], now)
        db.execute("INSERT INTO currency_demands VALUES (?,?,?,?)", (owner, spec["applicationId"], spec["demandId"], spec["jobId"]))
        if spec["workloadKind"] == "blast-scalar-v1":
            db.execute("INSERT OR IGNORE INTO prs_work_claims VALUES (?,?,?,?,?)", (owner, spec["applicationId"], spec["accordTaskId"], spec["inputDigest"], spec["jobId"]))
        if spec["mode"] != "batch":
            db.execute("INSERT INTO currency_intervals VALUES (?,?,?,?,?,?)", (owner, spec["sessionId"], resource, units(spec["tickStart"], allow_zero=True), units(spec["tickEnd"]), spec["jobId"]))
        db.execute("UPDATE currency_quotes SET job_id=? WHERE id=?", (spec["jobId"], payload["quoteId"]))
        return {"job": spec, "receipt": receipt}

    def _funding_id(self, db, job_id):
        return db.execute("SELECT transaction_id FROM currency_outputs WHERE escrow_job=?", (job_id,)).fetchone()[0]

    def _job(self, db, payload, identity):
        require(type(payload) is dict and "jobId" in payload, "job-id-required")
        digest_id(payload["jobId"])
        row = db.execute("SELECT * FROM currency_jobs WHERE id=?", (payload["jobId"],)).fetchone()
        require(row is not None, "job-not-found", 404)
        terms = json.loads(row["spec"])
        require(identity["passportId"] in [row["owner"], row["worker"], *terms["job"]["verifierPassportIds"]], "job-not-authorized", 403)
        return row, terms

    def _job_status(self, db, payload, identity, reference, now):
        exact(payload, {"jobId"})
        row, terms = self._job(db, payload, identity)
        guard = self.evidence.status(db, row, terms, identity["passportId"])
        hidden = guard is not None and guard["phase"] != "complete" and identity["passportId"] != row["worker"]
        return {"job": terms["job"], "state": row["state"], "result": json.loads(row["result"]) if row["result"] and not hidden else None,
                "evidenceCount": db.execute("SELECT count(*) FROM currency_evidence WHERE job_id=?", (row["id"],)).fetchone()[0],
                **({"evidenceGuard": guard} if guard is not None else {})}

    def _assignments(self, db, payload, identity, reference, now):
        exact(payload, set())
        jobs = []
        rows = db.execute("SELECT * FROM currency_jobs WHERE state='funded' AND deadline>? ORDER BY deadline", (now,)).fetchall()
        for row in rows:
            terms = json.loads(row["spec"])
            if terms.get("resourceClassId"):
                continue
            spec = terms["job"]
            if identity["passportId"] not in [row["worker"], *spec["verifierPassportIds"]]:
                continue
            if spec["mode"] != "batch" and "acceptBy" in spec and spec.get("acceptedAt") is None:
                if identity["passportId"] == row["worker"] and now < spec["acceptBy"] and not spec.get("declined"):
                    jobs.append({**spec, "role": "worker"})
                continue
            if spec["mode"] != "batch":
                plan = db.execute("SELECT p.body FROM currency_hosting_assignments a JOIN currency_hosting_plans p ON p.id=a.plan_id JOIN currency_hosting_resources r ON r.job_id=a.job_id WHERE a.job_id=? AND r.active=1 AND r.holder=?", (row["id"], row["worker"])).fetchone()
                if plan is None:
                    continue
                spec["hostingPlan"] = json.loads(plan[0])
            guard = self.evidence.status(db, row, terms, identity["passportId"])
            if guard is not None:
                if identity["passportId"] in [row["worker"], *spec["verifierPassportIds"]] and not guard["revealed"]:
                    jobs.append({**spec, "role": "worker" if identity["passportId"] == row["worker"] else "validator", "evidenceGuard": guard})
            elif identity["passportId"] == row["worker"] and row["result"] is None:
                jobs.append({**spec, "role": "worker"})
            elif identity["passportId"] in spec["verifierPassportIds"] and row["result"] is not None:
                voted = db.execute("SELECT 1 FROM currency_evidence WHERE job_id=? AND passport_id=?", (row["id"], identity["passportId"])).fetchone()
                if not voted:
                    jobs.append({**spec, "role": "validator", "result": json.loads(row["result"])})
            # Bound response bytes independently from the count of globally active jobs.
            if jobs and len(json.dumps(jobs, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > 210000:
                jobs.pop(); break
            if len(jobs) == 8:
                break
        return {"jobs": jobs, "serverTime": now}

    def _binding(self, payload, spec):
        require(all(payload[key] == spec[key] for key in ("jobId", "assignmentEpoch", "inputDigest", "runtimeManifestDigest")), "assignment-binding-invalid", 409)

    def _result(self, db, payload, identity, reference, now):
        exact(payload, {"jobId", "assignmentEpoch", "inputDigest", "runtimeManifestDigest", "resultCanonical", "resultDigest"})
        row, terms = self._job(db, payload, identity); spec = terms["job"]
        require(identity["passportId"] == row["worker"], "worker-required", 403)
        if spec["mode"] != "batch":
            require(db.execute("SELECT 1 FROM currency_hosting_resources WHERE job_id=? AND active=1 AND holder=?", (row["id"], row["worker"])).fetchone() is not None, "hosting-plan-required", 409)
        self._binding(payload, spec)
        if terms.get("resourceClassId"):
            self.resources.validate_result(db, payload, spec, terms["maximumInputBytes"])
        elif spec["workloadKind"] == "realm-host-live-v1":
            self.hosting.validate_realm_result(db, row, spec, payload, terms["maximumInputBytes"])
        else:
            validate_result(payload, spec, terms["maximumInputBytes"])
        result = {"resultCanonical": payload["resultCanonical"], "resultDigest": payload["resultDigest"]}
        if row["result"]:
            require(json.loads(row["result"]) == result, "result-already-committed", 409)
            return {"accepted": True, "jobId": row["id"]}
        require(row["state"] == "funded" and now < row["deadline"], "assignment-closed", 409)
        db.execute("UPDATE currency_jobs SET result=? WHERE id=?", (canonical(result), row["id"]))
        return {"accepted": True, "jobId": row["id"]}

    def _evidence(self, db, payload, identity, reference, now):
        exact(payload, {"jobId", "assignmentEpoch", "inputDigest", "runtimeManifestDigest", "resultDigest", "replayDigest", "accepted"})
        row, terms = self._job(db, payload, identity); spec = terms["job"]
        require(not self.evidence.guarded(terms), "sealed-evidence-required", 409)
        self._binding(payload, spec)
        owner = identity["passportId"]
        require(owner in spec["verifierPassportIds"], "assigned-validator-required", 403)
        require(type(payload["accepted"]) is bool, "verdict-invalid")
        digest_id(payload["resultDigest"]); digest_id(payload["replayDigest"])
        operator = self._operator(owner)["operatorId"]
        require("validator" in self._operator(owner)["roles"] and operator not in {self._operator(row["worker"])["operatorId"], self._operator(row["owner"])["operatorId"]}, "operator-independence-invalid", 403)
        prior = db.execute("SELECT body FROM currency_evidence WHERE job_id=? AND operator_id=?", (row["id"], operator)).fetchone()
        if prior:
            require(json.loads(prior[0]) == payload, "verdict-already-committed", 409)
            return {"accepted": True, "jobId": row["id"]}
        require(row["state"] == "funded" and row["result"] is not None and now < row["deadline"], "verification-closed", 409)
        result = json.loads(row["result"])
        match = payload["accepted"] and payload["resultDigest"] == result["resultDigest"] and payload["replayDigest"] == result["resultDigest"]
        db.execute("INSERT INTO currency_evidence VALUES (?,?,?,?,?)", (row["id"], operator, owner, reference, canonical(payload)))
        if not match:
            db.execute("UPDATE currency_jobs SET state='disputed' WHERE id=?", (row["id"],))
        elif db.execute("SELECT count(*) FROM currency_evidence WHERE job_id=?", (row["id"],)).fetchone()[0] == 2:
            # A payer cannot withhold a settlement request after accepted work.
            return {"accepted": True, "jobId": row["id"], **self._settle(db, {"jobId": row["id"]}, identity, reference, now)}
        return {"accepted": True, "jobId": row["id"], "state": "funded" if match else "disputed"}

    def _proof_commit(self, db, payload, identity, reference, now):
        row, terms = self._job(db, payload, identity)
        return self.evidence.commit(db, row, terms, payload, identity, reference, now)

    def _proof_reveal(self, db, payload, identity, reference, now):
        row, terms = self._job(db, payload, identity)
        result = self.evidence.reveal(db, row, terms, payload, identity, reference, now)
        if result.get("readyToSettle"):
            return {**result, **self._settle(db, {"jobId": row["id"]}, identity, reference, now)}
        return result

    def _escrow(self, db, job_id):
        rows = db.execute("SELECT output_id,amount,owner,asset FROM currency_outputs WHERE escrow_job=? AND spent_by IS NULL", (job_id,)).fetchall()
        require(len(rows) == 1, "escrow-not-spendable", 409)
        return rows[0]

    def _settle(self, db, payload, identity, reference, now):
        exact(payload, {"jobId"})
        row, terms = self._job(db, payload, identity)
        if row["state"] == "settled":
            return {"state": "settled", "receipt": self._receipt(db, row["settlement_id"])}
        require(row["state"] == "funded" and now < row["refund_at"], "settlement-closed", 409)
        votes = db.execute("SELECT passport_id,operator_id,body FROM currency_evidence WHERE job_id=?", (row["id"],)).fetchall()
        if len(votes) != 2 or not row["result"]:
            return {"state": "pending", "evidenceCount": len(votes)}
        result = json.loads(row["result"])
        for vote in votes:
            evidence = json.loads(vote["body"])
            require(evidence["accepted"] and evidence["resultDigest"] == evidence["replayDigest"] == result["resultDigest"], "verification-failed", 409)
            require(vote["passport_id"] in terms["job"]["verifierPassportIds"], "validator-assignment-invalid", 409)
        participants = [row["worker"], *terms["job"]["verifierPassportIds"]]
        require(len({self._operator(item)["operatorId"] for item in participants}) == 3, "operator-independence-invalid", 409)
        require(all(self._operator(item)["operatorId"] not in {terms["requesterOperatorId"], self._operator(row["owner"])["operatorId"]} for item in participants), "requester-independence-invalid", 409)
        for participant in participants:
            admission = db.execute("SELECT admitted,operator_id FROM currency_admissions WHERE passport_id=?", (participant,)).fetchone()
            pinned = next((item for item in terms["admissions"] if item["passportId"] == participant), None)
            require(admission is not None and admission["admitted"] and pinned and admission["operator_id"] == pinned["operatorId"]
                    and ("worker" if participant == row["worker"] else "validator") in self._operator(participant)["roles"], "participant-not-admitted", 409)
            registered = db.execute("SELECT revoked FROM currency_identities WHERE passport_id=?", (participant,)).fetchone()
            require(registered is not None and not registered[0], "participant-revoked", 409)
        # Accepted jobs retain their original policy across deployment changes.
        # Absence identifies legacy accepted terms; new production quotes cannot
        # omit the pin, while qualification may explicitly pin a null waiver.
        verify_auditor_quorum(terms.get("verificationPolicy"),
            [self._operator(owner) for owner in terms["job"]["verifierPassportIds"]],
            terms["requesterOperatorId"], self._operator(row["worker"])["operatorId"])
        self.evidence.require_settle(db, row, terms)
        if terms.get("resourceClassId"):
            self.resources.verify_verification_terms(db, terms, row["owner"])
        if terms.get("resourceClassId") and not self.resources.retention_ready(db, terms["job"]):
            return {"state": "waiting-retention", "evidenceCount": len(votes)}
        escrow = self._escrow(db, row["id"])
        worker_amount = units(terms["workerAmount"])
        # The quoted fee sits on top of what the payer pays the earners and is destroyed; their pay is untouched.
        fee = units(terms.get("feeAmount", "0"), allow_zero=True)
        held = worker_amount * (terms.get("heldBack") or {}).get("bps", 0) // 10000
        outputs = [{"owner": row["worker"], "amount": str(worker_amount - held), "escrowJob": None}] if worker_amount - held else []
        if held:
            outputs.append({"owner": row["worker"], "amount": str(held), "escrowJob": "held:" + row["id"]})
        payouts = terms.get("verifierAmounts", [terms.get("verifierAmount")] * 2)
        outputs.extend({"owner": item, "amount": payouts[index], "escrowJob": None} for index, item in enumerate(terms["job"]["verifierPassportIds"]))
        settlement_asset = terms.get("settlementAssetId", self.config.asset["id"])
        if terms.get("resourceClassId"):
            outputs = [{**item, "asset": terms["settlementAssetId"]} for item in outputs]
        receipt = self._commit(db, "resources.settle" if terms.get("resourceClassId") else "compute.settle", [escrow["output_id"]], outputs, row["id"], now,
                               burn={settlement_asset: fee} if fee else None)
        db.execute("UPDATE currency_jobs SET state='settled',settlement_id=? WHERE id=?", (receipt["body"]["transactionId"], row["id"]))
        self.demands.completed(db, row["id"], "settled")
        if terms["job"]["mode"] != "batch":
            db.execute("UPDATE currency_hosting_intervals SET closed=1 WHERE job_id=?", (row["id"],))
        return {"state": "settled", "receipt": receipt}

    def _refund_job(self, db, row, now):
        if row["state"] == "refunded":
            return {"state": "refunded", "receipt": self._receipt(db, row["settlement_id"])}
        require(row["state"] in ("funded", "disputed", "cancelled"), "refund-closed", 409)
        escrow = self._escrow(db, row["id"])
        output = {"owner": row["owner"], "amount": str(escrow["amount"]), "escrowJob": self.demands.refund_escrow(db, row["id"], now)}
        if escrow["asset"] != self.config.asset["id"]:
            output["asset"] = escrow["asset"]
        receipt = self._commit(db, "compute.refund", [escrow["output_id"]], [output], row["id"], now)
        db.execute("UPDATE currency_jobs SET state='refunded',settlement_id=? WHERE id=?", (receipt["body"]["transactionId"], row["id"]))
        self.demands.completed(db, row["id"], "refunded")
        db.execute("UPDATE currency_hosting_resources SET active=0 WHERE job_id=?", (row["id"],))
        db.execute("UPDATE currency_hosting_intervals SET closed=1 WHERE job_id=?", (row["id"],))
        db.execute("DELETE FROM currency_hosting_entities WHERE resource_id IN (SELECT resource_id FROM currency_hosting_resources WHERE job_id=?)", (row["id"],))
        return {"state": "refunded", "receipt": receipt}

    def _cancel(self, db, payload, identity, reference, now):
        exact(payload, {"jobId"})
        row, terms = self._job(db, payload, identity)
        require(row["owner"] == identity["passportId"], "payer-required", 403)
        require(terms["job"]["mode"] == "batch" or now >= row["refund_at"], "live-interval-refund-not-due", 409)
        require(row["result"] is None and db.execute("SELECT 1 FROM currency_evidence WHERE job_id=?", (row["id"],)).fetchone() is None, "work-already-delivered", 409)
        if row["state"] == "refunded" or now >= row["refund_at"]:
            return self._refund_job(db, row, now)
        require(row["state"] in ("funded", "cancelled"), "cancellation-closed", 409)
        db.execute("UPDATE currency_jobs SET state='cancelled' WHERE id=?", (row["id"],))
        return {"state": "cancelled", "refundAt": row["refund_at"]}

    def _refund(self, db, payload, identity, reference, now):
        exact(payload, {"jobId"})
        row, _ = self._job(db, payload, identity)
        require(now >= row["refund_at"], "refund-not-due", 409)
        return self._refund_job(db, row, now)

    def refund_expired(self):
        """Also runs at startup, so process downtime cannot extend escrow forever."""
        now = self.clock()
        with self.store.transaction() as db:
            self.resources.expire(db, now)
            self.exchange.expire(db, now)
            self.demands.expire(db, now)
            self.resources.release_held(db, now)
            self.issuance.sweep(db, now)
            rows = db.execute("SELECT * FROM currency_jobs WHERE state IN ('funded','disputed','cancelled') AND refund_at<=? ORDER BY refund_at LIMIT 128", (now,)).fetchall()
            for row in rows:
                self._refund_job(db, row, now)
        if rows:
            logger.info("Settlement refunded expired jobs count=%d", len(rows))
        return len(rows)

    def _reassign(self, db, payload, identity, reference, now):
        exact(payload, {"jobId"}, {"inputCanonical", "checkpointCanonical", "checkpointDigest"})
        row, terms = self._job(db, payload, identity)
        spec = terms["job"]
        require(not terms.get("resourceClassId"), "resource-reassignment-requires-new-demand", 409)
        if spec["mode"] == "batch":
            exact(payload, {"jobId"})
        else:
            exact(payload, {"jobId", "inputCanonical", "checkpointCanonical", "checkpointDigest"})
        require(row["owner"] == identity["passportId"], "payer-required", 403)
        if row["state"] == "settled":
            return {"state": "settled", "receipt": self._receipt(db, row["settlement_id"])}
        require(row["state"] == "funded" and row["deadline"] <= now < row["refund_at"], "reassignment-not-due", 409)
        epoch = units(spec["assignmentEpoch"])
        require(epoch < 3, "assignment-limit", 409)
        require(spec["mode"] in self.config.policy["modes"], "mode-not-enabled", 403)
        profile = self.config.policy.get("hostingProfiles", {}).get(spec["runtimeManifestDigest"], {})
        worker, validators = self._choose_participants(db, row["owner"], spec["mode"], spec["workloadKind"], now, exclude=(row["worker"],), exclude_job_id=row["id"], maximum_latency=profile.get("maximumLatencyMs"), verification_policy=terms.get("verificationPolicy"))
        evidence = [dict(item) for item in db.execute("SELECT * FROM currency_evidence WHERE job_id=?", (row["id"],)).fetchall()]
        db.execute("INSERT INTO currency_assignment_history VALUES (?,?,?,?,?)", (row["id"], str(epoch), row["spec"], row["result"], canonical(evidence)))
        db.execute("DELETE FROM currency_evidence WHERE job_id=?", (row["id"],))
        spec.update({"assignmentEpoch": str(epoch + 1), "workerPassportId": worker["passportId"], "verifierPassportIds": [item["passportId"] for item in validators], "deadline": min(now + terms["assignmentDurationMs"], row["refund_at"])})
        terms["admissions"] = [worker, *validators]
        if spec["mode"] != "batch":
            self.hosting.reassign(db, row, terms, payload, reference, now)
        db.execute("UPDATE currency_jobs SET worker=?,deadline=?,spec=?,result=NULL WHERE id=?", (worker["passportId"], spec["deadline"], canonical(terms), row["id"]))
        return {"job": spec, "state": "funded"}
