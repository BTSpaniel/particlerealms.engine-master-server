# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Durable rejection tombstones retain idempotency without retaining request payloads."""
import sqlite3
from types import SimpleNamespace

import pytest

from settlement.contracts import REQUEST_FORMAT, SettlementError
from settlement.migrations import apply_migrations
import settlement.outcomes as outcomes


class _Service:
    def __init__(self):
        self.store = SimpleNamespace(storage_budget=SimpleNamespace(
            limit_bytes=1_500_000_000, recovery_reserve_bytes=134_217_728))

    def _response(self, request_id, result, now, ledger_id=None, network_id=None,
                  request_digest=None):
        return {"body": {"format": "test-response-v1", "networkId": network_id or "test",
                         "requestId": request_id, "issuedAt": now, "result": result,
                         "requestDigest": request_digest}}


@pytest.fixture
def rejection_db():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    apply_migrations(db, (outcomes.REJECTION_MIGRATION,))
    db.execute("CREATE TABLE currency_requests (passport_id TEXT NOT NULL, request_id TEXT NOT NULL, request_digest TEXT NOT NULL, response TEXT NOT NULL, request_envelope TEXT NOT NULL, PRIMARY KEY(passport_id,request_id))")
    try:
        yield db
    finally:
        db.close()


def _body(passport, request_id, padding=""):
    return {"format": REQUEST_FORMAT, "networkId": "test", "requestId": request_id,
            "passportId": passport, "identityHeadId": "head", "issuedAt": 1,
            "expiresAt": 2, "action": "transfer.submit", "payload": {"padding": padding}}


def _record(db, passport, request_id, padding=""):
    return outcomes.record_rejection(
        _Service(), db, _body(passport, request_id, padding),
        {"error": {"code": "transfers-disabled"}}, 1)


def test_rejection_record_omits_request_payload(rejection_db):
    passport = "prid:v1:user:" + "a" * 64
    _record(rejection_db, passport, "large-rejection", "x" * 200_000)
    columns = {row[1] for row in rejection_db.execute("PRAGMA table_info(currency_rejections)")}
    row = outcomes.request_outcome(rejection_db, passport, "large-rejection")
    assert "request_envelope" not in columns
    assert row["request_envelope"] is None
    assert row["action"] == "transfer.submit"
    assert row["response"] and len(row["response"].encode()) < outcomes.MAX_REJECTION_RECORD_BYTES


def test_successful_request_audit_record_remains_readable(rejection_db):
    passport = "prid:v1:user:" + "1" * 64
    rejection_db.execute("INSERT INTO currency_requests VALUES (?,?,?,?,?)", (
        passport, "successful", "sha256:256:" + "2" * 64,
        '{"body":{"result":{"state":"committed"}}}',
        '{"body":{"action":"transfer.submit","payload":{"amount":"10"}}}'))
    row = outcomes.request_outcome(rejection_db, passport, "successful")
    assert row["action"] is None
    assert '"amount":"10"' in row["request_envelope"]


def test_per_passport_rejection_rows_are_bounded(rejection_db, monkeypatch):
    monkeypatch.setattr(outcomes, "MAX_REJECTION_ROWS_PER_PASSPORT", 1)
    passport = "prid:v1:user:" + "b" * 64
    _record(rejection_db, passport, "first")
    with pytest.raises(SettlementError, match="rejection-storage-capacity"):
        _record(rejection_db, passport, "second")
    assert rejection_db.execute(
        "SELECT count(*) FROM currency_rejections WHERE passport_id=?", (passport,)).fetchone()[0] == 1


def test_per_passport_rejection_bytes_are_bounded(rejection_db, monkeypatch):
    passport = "prid:v1:user:" + "c" * 64
    _record(rejection_db, passport, "first")
    retained = rejection_db.execute(
        "SELECT stored_bytes FROM currency_rejections WHERE passport_id=?", (passport,)).fetchone()[0]
    monkeypatch.setattr(outcomes, "MAX_REJECTION_BYTES_PER_PASSPORT", retained)
    with pytest.raises(SettlementError, match="rejection-storage-capacity"):
        _record(rejection_db, passport, "second")


def test_global_rejection_rows_bound_distinct_passports(rejection_db, monkeypatch):
    monkeypatch.setattr(outcomes, "MAX_REJECTION_ROWS_GLOBAL", 1)
    _record(rejection_db, "prid:v1:user:" + "d" * 64, "first")
    with pytest.raises(SettlementError, match="rejection-storage-capacity"):
        _record(rejection_db, "prid:v1:user:" + "e" * 64, "second")
    assert rejection_db.execute("SELECT count(*) FROM currency_rejections").fetchone()[0] == 1


def test_global_rejection_bytes_bound_distinct_passports(rejection_db, monkeypatch):
    _record(rejection_db, "prid:v1:user:" + "f" * 64, "first")
    retained = rejection_db.execute("SELECT stored_bytes FROM currency_rejections").fetchone()[0]
    monkeypatch.setattr(outcomes, "MAX_REJECTION_BYTES_GLOBAL", retained)
    with pytest.raises(SettlementError, match="rejection-storage-capacity"):
        _record(rejection_db, "prid:v1:user:" + "0" * 64, "second")
