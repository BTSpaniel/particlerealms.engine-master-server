# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Authenticate and commit negative monetary outcomes before signing them."""
import json
import logging
from contextlib import nullcontext

from .contracts import SettlementError, canonical, content_id, require
from .read_replay import TRANSIENT_REQUEST_ACTIONS

logger = logging.getLogger(__name__)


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
            service._accept_identity(db, identity)
            digest = content_id(body, "particle-currency.request", body["format"])
            ledger = service.ledger_id if body.get("ledgerId") is not None else None
            previous = db.execute("SELECT request_digest,response FROM currency_requests WHERE passport_id=? AND request_id=?",
                (body["passportId"], body["requestId"])).fetchone()
            if previous:
                require(previous["request_digest"] == digest, "request-id-conflict", 409)
                result = json.loads(previous["response"])["body"]["result"]
                return service._response(body["requestId"], result, now, ledger, request_digest=digest), True
            if service.enable_read_replay:
                service.read_replay.get(body["passportId"], body["requestId"], digest, now)
            result = {"error": {"code": error.code, "message": "Currency request rejected: " + error.code}}
            response = service._response(body["requestId"], result, now, ledger, request_digest=digest)
            db.execute("INSERT INTO currency_requests VALUES (?,?,?,?,?)", (body["passportId"], body["requestId"],
                digest, canonical(response), canonical(envelope)))
        logger.info("Settlement rejection committed action=%s code=%s", body["action"], error.code)
        return response, False
    except SettlementError as authentication_error:
        if authentication_error.status >= 500:
            raise
        logger.debug("Settlement rejection remains unsigned code=%s", authentication_error.code)
        return None
