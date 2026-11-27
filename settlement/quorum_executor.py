# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Deterministic financial transitions invoked only by finalized ABCI blocks.

An ABCI application is not a consensus engine. CometBFT decides the block; this
executor atomically commits its logical state, height and results. Mempool and
proposal inspection never call a mutating service handler. Node keys and clocks
are deliberately absent from receipts and the application hash.
"""
from contextlib import contextmanager
import hashlib
import json
import sqlite3

from .contracts import (SettlementError, canonical, canonical_request, content_id, exact, identifier,
                        integer, parse_json, require, MAX_RECOVERY_BYTES)
from .identity import authenticate, fingerprint
from .migrations import apply_migrations
from .outcomes import rejected_outcome
from .read_replay import OBSERVATIONAL_ACTIONS
from .service import SettlementService
from .storage import ledger_migrations
from .storage_budget import LedgerStorageBudget, RECOVERY_ACTIONS

VERSION = "particle-currency-quorum-executor-v1"
MAX_BLOCK_TRANSACTIONS = 32
MAX_BLOCK_BYTES = 1048576
MAX_TRANSACTION_BYTES = 262144
LOGICAL_CAPACITY_VERSION = "particle-currency-logical-capacity-v1"
QUORUM_OBSERVATIONAL_ACTIONS = OBSERVATIONAL_ACTIONS | {"wallet.operation"}


class _LogicalCapacity(Exception):
    """Rollback this request without recording a permanent monetary outcome."""
FINANCIAL_ACTIONS = frozenset({
    "wallet.snapshot", "wallet.activity", "wallet.events", "wallet.operation", "wallet.issuance",
    "wallet.supplyReport", "wallet.balanceProof", "wallet.paymentRequestCode", "identity.update",
    "transfer.prepare", "transfer.submit", "exchange.offer", "exchange.quote", "exchange.submit",
    "exchange.cancel", "exchange.status", "swap.lock", "swap.claim", "swap.refund", "swap.status",
    "network.pricing.current", "network.pricing.update",
    "resources.catalog",
})


class QuorumStore:
    """One SQLite writer; each request is a savepoint inside its finalized block."""
    def __init__(self, config, *, memory=False):
        self.path = config.database_path
        self.memory = memory
        self.storage_budget = LedgerStorageBudget(self.path, config.storage_limit_bytes,
            config.recovery_reserve_bytes, config.min_free_bytes)
        self.connection = None
        self.active_block = False

    def configure_storage(self, limit_bytes, recovery_reserve_bytes, min_free_bytes):
        self.storage_budget = LedgerStorageBudget(self.path, limit_bytes, recovery_reserve_bytes, min_free_bytes)

    @staticmethod
    def require_quorum_origin(db):
        """An existing service ledger is not an authenticated Comet checkpoint.

        Check before changing journal mode or applying migrations. Empty schema
        from an interrupted first initialization is safe; importing monetary or
        workload history requires a separate, explicitly versioned migration.
        """
        tables = [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        if "quorum_commit" in tables and db.execute("SELECT 1 FROM quorum_commit WHERE singleton=1").fetchone():
            return
        for table in tables:
            if table == "_schema_migrations" or table.startswith("sqlite_"):
                continue
            quoted = '"' + table.replace('"', '""') + '"'
            require(db.execute(f"SELECT 1 FROM {quoted} LIMIT 1").fetchone() is None,
                    "quorum-service-ledger-import-unsupported", 503)

    async def initialize(self):
        if self.connection is not None:
            return
        if not self.memory:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(":memory:" if self.memory else self.path, isolation_level=None)
        self.connection.row_factory = sqlite3.Row
        try:
            self.require_quorum_origin(self.connection)
        except BaseException:
            self.connection.close()
            self.connection = None
            raise
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.execute("PRAGMA busy_timeout=10000")
        self.connection.execute("PRAGMA journal_mode=" + ("MEMORY" if self.memory else "WAL"))
        self.admit(True)
        apply_migrations(self.connection, ledger_migrations())
        self.connection.execute("CREATE TABLE IF NOT EXISTS quorum_commit (singleton INTEGER PRIMARY KEY CHECK(singleton=1), height INTEGER NOT NULL, block_hash TEXT NOT NULL, app_hash TEXT NOT NULL, block_time INTEGER NOT NULL, config_hash TEXT NOT NULL)")

    def admit(self, recovery):
        if not self.memory:
            self.storage_budget.prepare(self.connection, recovery)

    @contextmanager
    def transaction(self):
        db = self.connection
        require(db is not None, "quorum-store-not-open", 503)
        nested = db.in_transaction
        db.execute("SAVEPOINT request_transition" if nested else "BEGIN IMMEDIATE")
        try:
            yield db
            db.execute("RELEASE SAVEPOINT request_transition" if nested else "COMMIT")
        except BaseException:
            if nested:
                db.execute("ROLLBACK TO SAVEPOINT request_transition")
                db.execute("RELEASE SAVEPOINT request_transition")
            else:
                db.rollback()
            raise

    def close(self):
        if self.connection is not None:
            self.connection.rollback()
            self.connection.close()
            self.connection = None


class _FinalizedService(SettlementService):
    def __init__(self, config, store, genesis, clock):
        super().__init__(config, clock=clock, store=store)
        self.genesis_manifest = genesis
        self.ledger_id = content_id(genesis, "particle-currency.ledger", "particle-currency-ledger-v1")
        self.enable_read_replay = False
        self.durable_rejections = False
        self.executing_digest = content_id(genesis, "particle-currency.genesis", "particle-currency-genesis-v1")

    def handle(self, envelope, expected_action=None):
        require(self.store.active_block, "quorum-finalized-block-required", 503)
        return super().handle(envelope, expected_action)

    def _response(self, request_id, result, now, ledger_id=None, network_id=None, request_digest=None):
        return {"body": {"format": "particle-currency-response-v2", "ledgerId": self.ledger_id,
            "networkId": network_id or self.request_network, "requestId": request_id, "respondedAt": now, "result": result}}

    def _signed_record(self, body, domain):
        return {"body": body, "finalityReference": {"ledgerId": self.ledger_id,
            "requestDigest": self.executing_digest,
            "recordDigest": content_id(body, "particle-currency.quorum-record", body["format"])}}

    def _operation(self, db, payload, identity, reference, now):
        # A finalized lookup authenticates the negative result. An expired signed
        # original can never execute later, so storing a new tombstone for every
        # lookup would spend the recovery reserve without adding replay safety.
        exact(payload, {"requestId"}, {"originalRequest"})
        request_id = identifier(payload["requestId"])
        if db.execute("SELECT 1 FROM currency_requests WHERE passport_id=? AND request_id=?",
                      (identity["passportId"], request_id)).fetchone():
            return super()._operation(db, payload, identity, reference, now)
        original = payload.get("originalRequest")
        if original is None:
            return {"state": "not-found", "requestId": request_id}
        require(type(original) is dict and type(original.get("body")) is dict, "operation-original-invalid")
        issued = integer(original["body"].get("issuedAt"))
        require(issued <= now, "operation-original-future")
        body, original_identity = self.authenticate_request(original, issued, allow_history=True)
        # A migrated V1 original is historical evidence, not a new executable
        # command. The outer finalized lookup still requires V2 in check().
        require(body["requestId"] == request_id and original_identity["passportId"] == identity["passportId"],
                "operation-owner-mismatch", 403)
        if body["expiresAt"] > now:
            return {"state": "not-found", "requestId": request_id}
        return {"state": "not-committed", "requestId": request_id, "action": body["action"], "reason": "request-expired"}


class QuorumExecutor:
    def __init__(self, config, genesis, *, chain_id, genesis_time_ms, memory=False):
        exact(genesis, {"networkId", "asset", "treasuryPassportId", "genesisAmount", "servicePublicKeyHex"})
        fingerprint(genesis["servicePublicKeyHex"])
        require(genesis["networkId"] == config.network_id and genesis["asset"] == config.asset
                and genesis["treasuryPassportId"] == config.treasury_passport_id
                and genesis["genesisAmount"] == config.genesis_amount, "quorum-genesis-config-mismatch", 503)
        require(type(chain_id) is str and 1 <= len(chain_id.encode()) <= 50, "quorum-chain-id-invalid")
        integer(genesis_time_ms)
        # Existing enabled workloads are never silently downgraded. Their random
        # challenge and browser authority contracts need an explicit quorum
        # entropy/finality version before they can be admitted to this executor.
        require(not config.compute_enabled and not config.bridges
                and not config.policy.get("issuance") and not (config.prs or {}).get("resourcesEnabled"),
                "quorum-workload-profile-not-supported", 503)
        self.config, self.genesis, self.chain_id = config, genesis, chain_id
        self.time_ms = genesis_time_ms
        self.genesis_time_ms = genesis_time_ms
        self.store = QuorumStore(config, memory=memory)
        self.service = _FinalizedService(config, self.store, genesis, lambda: self.time_ms)
        # Canonical economic state, row/column overhead and all immutable intent
        # history share this deterministic budget. It is deliberately smaller
        # than the physical DB+WAL ceiling; physical failures still halt a node.
        self.logical_limit_bytes = config.storage_limit_bytes // 4
        self.logical_recovery_reserve_bytes = config.recovery_reserve_bytes // 4
        self.logical_ordinary_bytes = self.logical_limit_bytes - self.logical_recovery_reserve_bytes
        self.configuration_hash = content_id({"version": VERSION, "chainId": chain_id, "genesis": genesis,
            "genesisTime": genesis_time_ms, "policy": config.policy, "operators": list(config.operators),
            "prs": config.prs, "pricingPolicy": config.pricing_policy, "networkPolicies": list(config.network_policies),
            "pricingControllers": list(config.pricing_controllers), "transfersEnabled": config.transfers_enabled,
            "logicalCapacity": {"format": LOGICAL_CAPACITY_VERSION, "limitBytes": self.logical_limit_bytes,
                "recoveryReserveBytes": self.logical_recovery_reserve_bytes, "tableOverhead": 256,
                "columnOverhead": 48, "rowOverhead": 128, "cellOverhead": 32}},
            "particle-currency.quorum-configuration", VERSION)
        self.pending = None

    async def open(self):
        await self.store.initialize()
        row = self.store.connection.execute("SELECT * FROM quorum_commit WHERE singleton=1").fetchone()
        if row:
            require(row["config_hash"] == self.configuration_hash, "quorum-execution-config-changed", 503)
            self.time_ms = row["block_time"]
            require(self.state_hash(row["height"], row["block_time"]) == row["app_hash"], "quorum-state-corrupt", 503)

    async def init_chain(self, chain_id, time_ms, expected_app_state):
        require(chain_id == self.chain_id and time_ms == self.genesis_time_ms
                and expected_app_state == self.configuration_hash, "quorum-chain-genesis-mismatch", 503)
        require(self.store.connection is not None, "quorum-store-not-open", 503)
        row = self.store.connection.execute("SELECT * FROM quorum_commit WHERE singleton=1").fetchone()
        if row:
            return bytes.fromhex(row["app_hash"])
        # One outer transaction covers original genesis records, assets, policies
        # and checkpoint. Restart either sees all of it or none of it.
        with self.store.transaction() as db:
            self.store.require_quorum_origin(db)
            await self.service.initialize()
            require(self.logical_state_bytes() <= self.logical_ordinary_bytes, "quorum-genesis-capacity", 503)
            app_hash = self.state_hash(0, time_ms)
            db.execute("INSERT INTO quorum_commit VALUES (1,0,'',?,?,?)", (app_hash, time_ms, self.configuration_hash))
        return bytes.fromhex(app_hash)

    def info(self):
        if self.pending is not None:
            return {"height": self.pending["height"] - 1, "appHash": self.pending["previousHash"]}
        row = self.store.connection.execute("SELECT * FROM quorum_commit WHERE singleton=1").fetchone()
        return {"height": row["height"] if row else 0, "appHash": bytes.fromhex(row["app_hash"]) if row else b""}

    def check(self, raw, time_ms=None):
        require(type(raw) is bytes and 0 < len(raw) <= MAX_RECOVERY_BYTES, "quorum-transaction-too-large")
        envelope = parse_json(raw, max_bytes=MAX_RECOVERY_BYTES)
        require(canonical_request(envelope).encode() == raw, "quorum-transaction-not-canonical")
        body, identity = self.service.authenticate_request(envelope,
            self.time_ms if time_ms is None else time_ms, allow_expired=True, allow_history=True)
        require(body["format"] == "particle-currency-request-v2", "quorum-request-v2-required")
        return envelope, body, identity

    def _execute(self, raw):
        try:
            envelope, body, identity = self.check(raw)
        except SettlementError:
            return {"code": 1, "data": b"", "gas_wanted": 0, "gas_used": 0}
        digest = content_id(body, "particle-currency.request", body["format"])
        self.service.executing_digest = digest
        try:
            with self.store.transaction():
                require(body["action"] in FINANCIAL_ACTIONS, "quorum-action-not-supported", 400)
                result = self.service.handle(envelope)["body"]["result"]
                encoded = self._result_bytes(body, digest, result)
                self._admit_logical(body["action"] in RECOVERY_ACTIONS)
        except _LogicalCapacity:
            return self._capacity_result(body, digest)
        except SettlementError as error:
            if error.status >= 500:
                raise  # Local capacity failure halts this validator, never forks its state.
            try:
                with self.store.transaction() as db:
                    if body["action"] in QUORUM_OBSERVATIONAL_ACTIONS:
                        # A valid historical signature is not current authority.
                        # Check again after the failed transition rolled back;
                        # stale lineages and revoked devices get no attributed
                        # result and cannot reserve a financial nonce.
                        require(error.code != "request-id-conflict", "request-id-conflict", 409)
                        _, current_identity = self.service.authenticate_request(envelope, self.time_ms,
                            allow_expired=True, allow_history=True)
                        self.service._accept_identity(db, current_identity, persist=body["action"] != "wallet.operation")
                        result = {"error": {"code": error.code}}
                    else:
                        outcome = rejected_outcome(self.service, envelope, None, error)
                        if outcome is None:
                            return {"code": 1, "data": b"", "gas_wanted": 0, "gas_used": 0}
                        result = outcome[0]["body"]["result"]
                    encoded = self._result_bytes(body, digest, result)
                    # Negative nonces must not exhaust space reserved for
                    # returning already locked funds, even for refund verbs.
                    self._admit_logical(False)
            except _LogicalCapacity:
                return self._capacity_result(body, digest)
            except SettlementError as authentication_error:
                if authentication_error.status >= 500:
                    raise
                return {"code": 1, "data": b"", "gas_wanted": 0, "gas_used": 0}
        return {"code": 0, "data": encoded, "gas_wanted": 0, "gas_used": 0}

    def logical_state_bytes(self):
        total = 0
        for table, columns in self._economic_tables():
            total += 256 + 48 * len(columns) + len(canonical(columns).encode()) + len(table.encode())
            for row in self.store.connection.execute('SELECT * FROM "' + table + '"'):
                total += 128 + 32 * len(columns) + len(canonical(list(row)).encode())
        return total

    def _admit_logical(self, recovery):
        require(type(recovery) is bool, "quorum-capacity-classification-invalid", 503)
        ceiling = self.logical_limit_bytes if recovery else self.logical_ordinary_bytes
        if self.logical_state_bytes() > ceiling:
            raise _LogicalCapacity()

    def _capacity_result(self, body, digest):
        # This is an unresolved retryable attempt, not a permanent rejection. A
        # client retains its exact signed request and queries its outcome before
        # retrying; neither new financial requests nor duplicate failures grow a
        # tombstone table while the ledger is at capacity.
        return {"code": 0, "data": self._result_bytes(body, digest,
            {"error": {"code": "quorum-storage-capacity", "retryable": True}}), "gas_wanted": 0, "gas_used": 0}

    def _result_bytes(self, body, digest, result):
        result_body = {"format": "particle-currency-quorum-result-v1", "ledgerId": self.service.ledger_id,
            "requestId": body["requestId"], "requestDigest": digest, "action": body["action"],
            "result": result, "executedAt": self.time_ms}
        encoded = canonical(result_body).encode()
        require(len(encoded) <= MAX_TRANSACTION_BYTES, "quorum-result-too-large")
        return encoded

    def finalize(self, *, height, block_hash, time_ms, transactions):
        integer(height, 1); integer(time_ms)
        require(type(block_hash) is bytes and len(block_hash) == 32, "quorum-block-hash-invalid")
        require(type(transactions) is list and len(transactions) <= MAX_BLOCK_TRANSACTIONS
                and all(type(tx) is bytes and len(tx) <= MAX_RECOVERY_BYTES for tx in transactions)
                and sum(map(len, transactions)) <= MAX_BLOCK_BYTES, "quorum-block-too-large")
        if self.pending is not None:
            require(self.pending["height"] == height and self.pending["blockHash"] == block_hash
                    and self.pending["time"] == time_ms and self.pending["transactions"] == transactions,
                    "quorum-conflicting-finalize", 503)
            return self.pending["result"]
        previous = self.store.connection.execute("SELECT * FROM quorum_commit WHERE singleton=1").fetchone()
        require(previous is not None and height == previous["height"] + 1 and time_ms >= previous["block_time"], "quorum-block-order-invalid", 503)
        # Empty blocks and mixed blocks must still progress after recovery uses
        # its reserve. Per-request deterministic logical admission is below this
        # node-local physical guard, never a node-specific financial result.
        self.store.admit(True)
        self.store.connection.execute("BEGIN IMMEDIATE")
        self.store.active_block, self.time_ms = True, time_ms
        try:
            results = [self._execute(raw) for raw in transactions]
            app_hash = self.state_hash(height, time_ms)
            self.store.connection.execute("UPDATE quorum_commit SET height=?,block_hash=?,app_hash=?,block_time=? WHERE singleton=1", (height, block_hash.hex(), app_hash, time_ms))
            result = {"txResults": results, "appHash": bytes.fromhex(app_hash)}
            self.pending = {"height": height, "blockHash": block_hash, "time": time_ms,
                "transactions": transactions, "result": result, "previousTime": previous["block_time"],
                "previousHash": bytes.fromhex(previous["app_hash"])}
            return result
        except BaseException:
            self.store.connection.rollback()
            self.time_ms = previous["block_time"]
            raise
        finally:
            self.store.active_block = False

    def commit(self):
        require(self.pending is not None, "quorum-no-finalized-block", 503)
        self.store.connection.commit()
        self.pending = None

    def abort(self):
        if self.pending is not None:
            self.store.connection.rollback()
            self.time_ms = self.pending["previousTime"]
            self.pending = None

    def state_hash(self, height, time_ms):
        digest = hashlib.sha256()
        digest.update((VERSION + "\0" + self.configuration_hash + "\0" + str(height) + "\0" + str(time_ms) + "\0").encode())
        # Migration execution timestamps and node-local consensus metadata are
        # excluded. Every economic table is included by an explicit namespace.
        for table, columns in self._economic_tables():
            order = ",".join('"' + column + '"' for column in columns)
            digest.update((table + "\0" + canonical(columns) + "\0").encode())
            for row in self.store.connection.execute('SELECT * FROM "' + table + '" ORDER BY ' + order):
                digest.update(canonical(list(row)).encode()); digest.update(b"\n")
        return digest.hexdigest()

    def _economic_tables(self):
        tables = [row[0] for row in self.store.connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND (name GLOB 'currency_*' OR name GLOB 'prs_*') ORDER BY name")]
        for table in tables:
            require(table.replace("_", "").isalnum(), "quorum-table-name-invalid", 503)
            yield table, [row[1] for row in self.store.connection.execute('PRAGMA table_info("' + table + '")')]
