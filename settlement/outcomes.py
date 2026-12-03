# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Authenticate and commit negative monetary outcomes before signing them."""
import json
import logging
from contextlib import nullcontext

from .contracts import SettlementError, canonical, content_id, require
from .migrations import ColumnSpec, Migration
from .read_replay import TRANSIENT_REQUEST_ACTIONS

logger = logging.getLogger(__name__)

MAX_REJECTION_RECORD_BYTES = 4096
MAX_REJECTION_ROWS_PER_PASSPORT = 64
MAX_REJECTION_BYTES_PER_PASSPORT = 65536
MAX_REJECTION_ROWS_GLOBAL = 8192
MAX_REJECTION_BYTES_GLOBAL = 8388608
REJECTION_STORAGE_FRACTION = 64

REJECTION_MIGRATION = Migration(
    migration_id="0016_bounded_rejection_outcomes",
    description="Compact, quota-accounted idempotency records for rejected requests",
    statements=(
        "CREATE TABLE currency_rejections (passport_id TEXT NOT NULL, request_id TEXT NOT NULL, request_digest TEXT NOT NULL, action TEXT NOT NULL CHECK(length(CAST(action AS BLOB))<=256), response TEXT NOT NULL, stored_bytes INTEGER NOT NULL CHECK(stored_bytes>0 AND stored_bytes<=4096), CHECK(stored_bytes=length(CAST(passport_id AS BLOB))+length(CAST(request_id AS BLOB))+length(CAST(request_digest AS BLOB))+length(CAST(action AS BLOB))+length(CAST(response AS BLOB))), PRIMARY KEY(passport_id,request_id))",
    ),
    required_columns={"currency_rejections": {
        "passport_id": ColumnSpec("TEXT", primary_key=True, not_null=True),
        "request_id": ColumnSpec("TEXT", primary_key=True, not_null=True),
        "request_digest": ColumnSpec("TEXT", not_null=True),
        "action": ColumnSpec("TEXT", not_null=True),
        "response": ColumnSpec("TEXT", not_null=True),
        "stored_bytes": ColumnSpec("INTEGER", not_null=True),
    }},
    required_unique_keys={"currency_rejections": (("passport_id", "request_id"),)},
    required_sql_fragments={"currency_rejections": (
        "CHECK(length(CAST(action AS BLOB))<=256)",
        "CHECK(stored_bytes>0 AND stored_bytes<=4096)",
    )},
)


def request_outcome(db, passport_id, request_id):
    """Find either a full successful audit record or a compact rejection."""
    row = db.execute(
        "SELECT request_digest,response,request_envelope,NULL AS action FROM currency_requests WHERE passport_id=? AND request_id=?",
        (passport_id, request_id)).fetchone()
    if row is None:
        row = db.execute(
            "SELECT request_digest,response,NULL AS request_envelope,action FROM currency_rejections WHERE passport_id=? AND request_id=?",
            (passport_id, request_id)).fetchone()
    return row


def _global_rejection_bytes(service):
    budget = getattr(getattr(service, "store", None), "storage_budget", None)
    if budget is None:
        return MAX_REJECTION_BYTES_GLOBAL
    ordinary_bytes = max(0, budget.limit_bytes - budget.recovery_reserve_bytes)
    return min(MAX_REJECTION_BYTES_GLOBAL, ordinary_bytes // REJECTION_STORAGE_FRACTION)


def record_rejection(service, db, body, result, now, ledger=None, *, network_id=None):
    """Store a bounded idempotency record without retaining attacker payloads."""
    digest = content_id(body, "particle-currency.request", body["format"])
    response = service._response(body["requestId"], result, now, ledger,
                                 network_id=network_id, request_digest=digest)
    encoded = canonical(response)
    fields = (body["passportId"], body["requestId"], digest, body["action"], encoded)
    stored_bytes = sum(len(value.encode("utf-8")) for value in fields)
    require(len(body["action"].encode("utf-8")) <= 256
            and stored_bytes <= MAX_REJECTION_RECORD_BYTES,
            "rejection-record-too-large", 413)
    principal = db.execute(
        "SELECT count(*),COALESCE(sum(stored_bytes),0) FROM currency_rejections WHERE passport_id=?",
        (body["passportId"],)).fetchone()
    total = db.execute(
        "SELECT count(*),COALESCE(sum(stored_bytes),0) FROM currency_rejections").fetchone()
    require(principal[0] < MAX_REJECTION_ROWS_PER_PASSPORT
            and principal[1] + stored_bytes <= MAX_REJECTION_BYTES_PER_PASSPORT
            and total[0] < MAX_REJECTION_ROWS_GLOBAL
            and total[1] + stored_bytes <= _global_rejection_bytes(service),
            "rejection-storage-capacity", 429)
    db.execute(
        "INSERT INTO currency_rejections(passport_id,request_id,request_digest,action,response,stored_bytes) VALUES (?,?,?,?,?,?)",
        (*fields, stored_bytes))
    return response


def rejected_outcome(service, envelope, expected_action, error):
    """Return (response, previously_committed), or None for unknown outcomes.

    The failed transition has already rolled back. A new write transaction
    rechecks authentication and the original nonce, including a possible commit
    by another process. No unauthenticated request can reserve a financial nonce.
    Storage failures propagate without turning uncertainty into a signed denial.
    """
    if not 400 <= error.status < 500 or error.code in {"endpoint-action-mismatch", "request-id-conflict"}:
        return None
    # A negative outcome must not consume space reserved for successful refund,
    # release and reconciliation work. If ordinary admission is exhausted, the
    # caller receives uncertainty and retains its original recovery operation.
    ordinary = service.store.recovery_write(False) if hasattr(service.store, "recovery_write") else nullcontext()
    try:
        with ordinary, service.store.transaction() as db:
            now = service.clock()
            body, identity = service.authenticate_request(envelope, now, allow_expired=True, allow_history=True)
            require(expected_action is None or expected_action == body["action"], "endpoint-action-mismatch")
            if body["action"] in TRANSIENT_REQUEST_ACTIONS:
                return None
            # Rejections validate any existing lineage and revocations without
            # allocating attacker-controlled identity history.
            service._accept_identity(db, identity, persist=False)
            digest = content_id(body, "particle-currency.request", body["format"])
            ledger = service.ledger_id if body.get("ledgerId") is not None else None
            previous = request_outcome(db, body["passportId"], body["requestId"])
            if previous:
                require(previous["request_digest"] == digest, "request-id-conflict", 409)
                result = json.loads(previous["response"])["body"]["result"]
                return service._response(body["requestId"], result, now, ledger, request_digest=digest), True
            if service.enable_read_replay:
                service.read_replay.get(body["passportId"], body["requestId"], digest, now)
            result = {"error": {"code": error.code, "message": "Currency request rejected: " + error.code}}
            response = record_rejection(service, db, body, result, now, ledger)
        logger.info("Settlement rejection committed action=%s code=%s", body["action"], error.code)
        return response, False
    except SettlementError as authentication_error:
        if authentication_error.status >= 500:
            raise
        logger.debug("Settlement rejection remains unsigned code=%s", authentication_error.code)
        return None
