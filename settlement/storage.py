# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Durable USO outputs with exclusive ownership of each BEGIN IMMEDIATE transaction."""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
import sqlite3
import threading
import time
import weakref

from .migrations import Migration, ColumnSpec, apply_migrations

from .contracts import require

STATEMENTS = (
    "CREATE TABLE currency_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE currency_identities (passport_id TEXT PRIMARY KEY, head_id TEXT NOT NULL, lineage TEXT NOT NULL, revoked INTEGER NOT NULL CHECK(revoked IN (0,1)))",
    "CREATE TABLE currency_revocations (grant_id TEXT NOT NULL, passport_id TEXT NOT NULL, record TEXT NOT NULL, PRIMARY KEY(passport_id,grant_id))",
    "CREATE TABLE currency_requests (passport_id TEXT NOT NULL, request_id TEXT NOT NULL, request_digest TEXT NOT NULL, response TEXT NOT NULL, request_envelope TEXT NOT NULL, PRIMARY KEY(passport_id,request_id))",
    "CREATE TABLE currency_transactions (sequence INTEGER PRIMARY KEY AUTOINCREMENT, transaction_id TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, created_at INTEGER NOT NULL, receipt TEXT NOT NULL)",
    "CREATE TABLE currency_outputs (output_id TEXT PRIMARY KEY, transaction_id TEXT NOT NULL REFERENCES currency_transactions(transaction_id), owner TEXT NOT NULL, amount INTEGER NOT NULL CHECK(typeof(amount)='integer' AND amount>0), asset TEXT NOT NULL, escrow_job TEXT, spent_by TEXT REFERENCES currency_transactions(transaction_id))",
    "CREATE INDEX currency_outputs_owner ON currency_outputs(owner,spent_by,escrow_job)",
    "CREATE TABLE currency_preparations (id TEXT PRIMARY KEY, owner TEXT NOT NULL, identity_head TEXT NOT NULL, expires_at INTEGER NOT NULL, body TEXT NOT NULL, transaction_id TEXT)",
    "CREATE TABLE currency_heartbeats (passport_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, body TEXT NOT NULL)",
    "CREATE TABLE currency_quotes (id TEXT PRIMARY KEY, owner TEXT NOT NULL, expires_at INTEGER NOT NULL, body TEXT NOT NULL, job_id TEXT UNIQUE)",
    "CREATE TABLE currency_jobs (id TEXT PRIMARY KEY, owner TEXT NOT NULL, worker TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('funded','disputed','cancelled','settled','refunded')), deadline INTEGER NOT NULL, refund_at INTEGER NOT NULL, spec TEXT NOT NULL, result TEXT, settlement_id TEXT UNIQUE REFERENCES currency_transactions(transaction_id), UNIQUE(owner,id))",
    "CREATE TABLE currency_evidence (job_id TEXT NOT NULL REFERENCES currency_jobs(id), operator_id TEXT NOT NULL, passport_id TEXT NOT NULL, request_digest TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(job_id,operator_id))",
    "CREATE TABLE currency_demands (owner TEXT NOT NULL, application_id TEXT NOT NULL, demand_id TEXT NOT NULL, job_id TEXT NOT NULL UNIQUE REFERENCES currency_jobs(id), PRIMARY KEY(owner,application_id,demand_id))",
    "CREATE TABLE currency_outbox (transaction_id TEXT PRIMARY KEY REFERENCES currency_transactions(transaction_id), payload TEXT NOT NULL)",
    "CREATE TABLE currency_admissions (passport_id TEXT PRIMARY KEY, operator_id TEXT NOT NULL, admitted INTEGER NOT NULL CHECK(admitted IN (0,1)), record TEXT NOT NULL)",
    "CREATE TABLE currency_intervals (owner TEXT NOT NULL, session_id TEXT NOT NULL, resource_id TEXT NOT NULL, tick_start INTEGER NOT NULL, tick_end INTEGER NOT NULL CHECK(tick_end>tick_start), job_id TEXT NOT NULL UNIQUE REFERENCES currency_jobs(id), PRIMARY KEY(owner,session_id,resource_id,tick_start,tick_end))",
    "CREATE TABLE currency_assignment_history (job_id TEXT NOT NULL REFERENCES currency_jobs(id), epoch TEXT NOT NULL, spec TEXT NOT NULL, result TEXT, evidence TEXT NOT NULL, PRIMARY KEY(job_id,epoch))",
)
MIGRATIONS = (Migration(
    migration_id="0001_currency_uso",
    description="Passport-bound funded-job USO settlement ledger",
    statements=STATEMENTS,
    required_columns={"currency_outputs": {"output_id": ColumnSpec("TEXT", primary_key=True), "amount": ColumnSpec("INTEGER", not_null=True), "spent_by": ColumnSpec("TEXT")}},
    required_unique_keys={"currency_requests": (("passport_id", "request_id"),), "currency_evidence": (("job_id", "operator_id"),), "currency_demands": (("owner", "application_id", "demand_id"),)},
    required_sql_fragments={"currency_outputs": ("CHECK(typeof(amount)='integer' AND amount>0)",)},
),)


def ledger_migrations():
    """One additive schema list shared by durable storage and in-memory tests."""
    from .hosting import HOSTING_MIGRATION, REALM_LIVE_MIGRATION
    from .resource_schema import PRS_MIGRATION, RUNNER_POLICY_MIGRATION, LEASE_TRANSFER_MIGRATION, SUPPLY_MIGRATION
    from .demand_budgets import DEMAND_MIGRATION
    from .evidence_schema import EVIDENCE_MIGRATION
    from .issuance import ISSUANCE_MIGRATION
    from .network_schema import NETWORK_MIGRATION, NETWORK_ALIAS_MIGRATION
    from .entities import ENTITY_FAULT_MIGRATION, ENTITY_HOST_MIGRATION, ENTITY_MIGRATION
    from .outcomes import REJECTION_MIGRATION
    return MIGRATIONS + (HOSTING_MIGRATION, PRS_MIGRATION, DEMAND_MIGRATION, EVIDENCE_MIGRATION, RUNNER_POLICY_MIGRATION, LEASE_TRANSFER_MIGRATION, SUPPLY_MIGRATION, ISSUANCE_MIGRATION, REALM_LIVE_MIGRATION, NETWORK_MIGRATION, NETWORK_ALIAS_MIGRATION, ENTITY_MIGRATION, ENTITY_HOST_MIGRATION, ENTITY_FAULT_MIGRATION, REJECTION_MIGRATION)


class _WriterCursor:
    """Cursor results can be consumed only by the thread holding the transaction."""
    def __init__(self, lease, cursor):
        self._lease = lease
        self._cursor = cursor

    def _current(self):
        self._lease.check()
        if self._cursor is None:
            raise sqlite3.ProgrammingError("Settlement cursor is closed")
        return self._cursor

    def fetchone(self):
        return self._current().fetchone()

    def fetchall(self):
        return self._current().fetchall()

    def fetchmany(self, size=1):
        return self._current().fetchmany(size)

    @property
    def rowcount(self):
        return self._current().rowcount

    @property
    def description(self):
        return self._current().description

    def __iter__(self):
        self._current()
        return self

    def __next__(self):
        return next(self._current())

    def close(self):
        self._lease.check()
        self._dispose()

    def _dispose(self):
        if self._cursor is not None:
            self._cursor.close()
            self._cursor = None
            self._lease._cursors.discard(self)


class _WriterLease:
    """The service uses execute, row metadata, fetch and iteration inside each write."""
    MAX_OPEN_CURSORS = 128

    def __init__(self, connection):
        self._connection = connection
        self._thread_id = threading.get_ident()
        self._cursors = weakref.WeakSet()

    def check(self):
        if self._connection is None or self._thread_id != threading.get_ident():
            raise sqlite3.ProgrammingError("Settlement transaction is inactive on this thread")

    def execute(self, sql, parameters=()):
        self.check()
        if len(self._cursors) >= self.MAX_OPEN_CURSORS:
            raise sqlite3.ProgrammingError("Settlement transaction cursor limit reached")
        cursor = _WriterCursor(self, self._connection.execute(sql, parameters))
        self._cursors.add(cursor)
        return cursor

    @property
    def in_transaction(self):
        self.check()
        return self._connection.in_transaction

    def __enter__(self):
        return self

    def __exit__(self, kind, original, traceback):
        self._connection = None
        failure = None
        for cursor in list(self._cursors):
            try:
                cursor._dispose()
            except sqlite3.Error as error:
                failure = failure or error
        if failure is not None:
            if original is None:
                raise failure
            original.add_note("Settlement cursor cleanup could not be confirmed")


class LedgerStore:
    def __init__(self, path, storage_limit_bytes=1500000000, recovery_reserve_bytes=134217728,
                 min_free_bytes=20000000000, *, persistent_writer=False):
        if type(persistent_writer) is not bool or persistent_writer and sqlite3.threadsafety != 3:
            raise ValueError("Persistent writer requires a serialized SQLite runtime")
        self.path = path
        from .storage_budget import LedgerStorageBudget
        self.storage_budget = LedgerStorageBudget(path, storage_limit_bytes, recovery_reserve_bytes, min_free_bytes)
        self.writer_lock = threading.RLock()
        self.context = threading.local()
        self.persistent_writer = persistent_writer
        self._writer = None
        self._closing = threading.Event()
        self.phase_observer = None
        self.phase_observer_failed = False
        self.storage_budget.phase_timer = self._phase

    @contextmanager
    def _phase(self, name):
        """Optional diagnostics cannot change the result of a durable write."""
        observer = self.phase_observer
        if observer is None:
            yield
            return
        started = time.perf_counter()
        try:
            yield
        finally:
            try:
                observer(name, (time.perf_counter() - started) * 1000)
            except BaseException:
                self.phase_observer_failed = True

    def configure_storage(self, limit_bytes, recovery_reserve_bytes, min_free_bytes):
        from .storage_budget import LedgerStorageBudget
        self.storage_budget = LedgerStorageBudget(self.path, limit_bytes, recovery_reserve_bytes, min_free_bytes)
        self.storage_budget.phase_timer = self._phase

    async def initialize(self):
        await asyncio.to_thread(self.migrate)

    def migrate(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path)
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            self.storage_budget.prepare(connection, recovery=True)
            apply_migrations(connection, ledger_migrations())
        finally:
            connection.close()

    def connect(self):
        return self._connect(shared_writer=False)

    def _connect(self, *, shared_writer):
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None, check_same_thread=not shared_writer)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA busy_timeout=10000")
            require(connection.execute("PRAGMA synchronous").fetchone()[0] == 2, "durability-unavailable", 503)
            require(connection.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal", "wal-required", 503)
            return connection
        except BaseException:
            connection.close()
            raise

    @contextmanager
    def transaction(self):
        with self._phase("storageLockWait"):
            self.writer_lock.acquire()
        try:
            if self._closing.is_set() or getattr(self.context, "writer_in_use", False):
                raise RuntimeError("Settlement writer is unavailable")
            connection = self._writer
            if connection is None:
                with self._phase("storageConnect"):
                    if self.persistent_writer:
                        connection = self._writer = self._connect(shared_writer=True)
                    else:
                        connection = self.connect()
            self.context.writer_in_use = self.persistent_writer
            failure = None
            try:
                with self._phase("storageAdmission"):
                    self.storage_budget.prepare(connection, getattr(self.context, "recovery", False))
                with self._phase("storageBegin"):
                    connection.execute("BEGIN IMMEDIATE")
                if self.persistent_writer:
                    with _WriterLease(connection) as lease:
                        yield lease
                else:
                    yield connection
                with self._phase("storageCommit"):
                    connection.commit()
            except BaseException as cause:
                failure = cause
                try:
                    connection.rollback()
                except BaseException:
                    cause.add_note("Settlement rollback could not be confirmed")
                raise
            finally:
                self.context.writer_in_use = False
                if not self.persistent_writer or failure is not None:
                    try:
                        with self._phase("storageClose"):
                            connection.close()
                        self._writer = None
                    except BaseException:
                        if self.persistent_writer:
                            self._closing.set()
                        if failure is None:
                            raise
                        failure.add_note("Settlement connection close could not be confirmed")
        finally:
            self.writer_lock.release()

    def close(self):
        """Refuse new leases, drain the current transaction, and close the owned writer."""
        if not self.persistent_writer:
            return
        if getattr(self.context, "writer_in_use", False):
            raise RuntimeError("Cannot close the current settlement transaction")
        self._closing.set()
        with self.writer_lock:
            if self._writer is not None:
                with self._phase("storageClose"):
                    self._writer.close()
                self._writer = None

    @contextmanager
    def recovery_write(self, enabled):
        previous = getattr(self.context, "recovery", False)
        self.context.recovery = bool(enabled)
        try:
            yield
        finally:
            self.context.recovery = previous

    def admit_growth(self, connection, *, recovery=False):
        require(connection.in_transaction, "ledger-growth-transaction-required", 503)
        return self.storage_budget.admit_open(connection, recovery)
