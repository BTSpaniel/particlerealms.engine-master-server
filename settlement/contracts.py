# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bounded, cross-runtime monetary encoding. Amounts never use floating point."""
from __future__ import annotations

import hashlib
import json
import re

MAX_UNITS = 2**63 - 1
SAFE_INTEGER = 2**53 - 1
REQUEST_FORMAT = "particle-currency-request-v1"
RESPONSE_FORMAT = "particle-currency-response-v1"
REQUEST_FORMAT_V2 = "particle-currency-request-v2"
RESPONSE_FORMAT_V2 = "particle-currency-response-v2"
MAX_BODY_BYTES = 262144
MAX_RECOVERY_BYTES = 2 * MAX_BODY_BYTES + 16384

# Signed action names and their HTTP paths are also used by clients that never
# start a settlement service. The HTTP adapter re-exports this same mapping.
ROUTES = {
    "/wallet/snapshot": "wallet.snapshot", "/wallet/activity": "wallet.activity",
    "/wallet/events": "wallet.events", "/wallet/operation": "wallet.operation",
    "/wallet/payment-request-code": "wallet.paymentRequestCode",
    "/wallet/supply-report": "wallet.supplyReport", "/wallet/balance-proof": "wallet.balanceProof", "/wallet/issuance": "wallet.issuance",
    "/identity": "identity.update", "/transfers/prepare": "transfer.prepare", "/transfers": "transfer.submit",
    "/quotes": "compute.quote", "/jobs": "compute.submit", "/jobs/status": "compute.status",
    "/jobs/heartbeat": "compute.heartbeat", "/jobs/assignments": "compute.assignments",
    "/jobs/result": "compute.result", "/jobs/evidence": "compute.evidence", "/jobs/settle": "compute.settle",
    "/jobs/proof-commit": "compute.proofCommit", "/jobs/proof-reveal": "compute.proofReveal",
    "/demand/budgets": "demand.createBudget", "/demand/budgets/status": "demand.status",
    "/demand/budgets/close": "demand.closeBudget", "/demand/quotes": "demand.quote", "/demand/jobs": "demand.submit",
    "/jobs/cancel": "compute.cancel", "/jobs/refund": "compute.refund", "/jobs/reassign": "compute.reassign",
    "/hosting/plan": "hosting.plan", "/hosting/status": "hosting.status",
    "/hosting/commit": "hosting.commit", "/hosting/window": "hosting.window",
    "/hosting/hosts": "compute.hosts", "/jobs/accept": "compute.accept", "/jobs/decline": "compute.decline",
    "/resources/catalog": "resources.catalog",
    "/resources/heartbeat": "resources.heartbeat",
    "/resources/offers": "resources.offer",
    "/resources/offers/withdraw": "resources.withdraw",
    "/resources/quotes": "resources.quote",
    "/resources/jobs": "resources.submit",
    "/resources/jobs/assignments": "resources.assignments",
    "/resources/jobs/status": "resources.status",
    "/resources/jobs/result": "resources.result",
    "/resources/jobs/evidence": "resources.evidence",
    "/resources/jobs/settle": "resources.settle",
    "/resources/jobs/cancel": "resources.cancel",
    "/resources/jobs/refund": "resources.refund",
    "/resources/jobs/delivery": "resources.delivery",
    "/resources/jobs/challenge": "resources.challenge",
    "/resources/jobs/challenge-result": "resources.challengeResult",
    "/resources/jobs/accept": "resources.accept",
    "/resources/jobs/decline": "resources.decline",
    "/resources/runners/policy": "resources.runnerPolicy",
    "/resources/runners/policy/set": "resources.setRunnerPolicy",
    "/resources/leases/stage": "resources.stageChunk",
    "/resources/leases/fetch": "resources.fetchStaged",
    "/resources/leases/ack": "resources.ackStaged",
    "/resources/leases/retrieve": "resources.requestRetrieval",
    "/resources/leases/status": "resources.leaseStatus",
    "/resources/leases/transfer": "resources.leaseTransfer",
    "/exchange/offers": "exchange.offer",
    "/exchange/quotes": "exchange.quote",
    "/exchange/submit": "exchange.submit",
    "/exchange/cancel": "exchange.cancel",
    "/exchange/status": "exchange.status",
    "/swaps/lock": "swap.lock", "/swaps/claim": "swap.claim",
    "/swaps/refund": "swap.refund", "/swaps/status": "swap.status",
    "/bridges/lock": "bridge.lock", "/bridges/mint": "bridge.mint",
    "/bridges/burn": "bridge.burn", "/bridges/release": "bridge.release",
    "/bridges/reject": "bridge.reject",
    "/entities/register": "entity.register", "/entities/transfer": "entity.transfer",
    "/entities/anchor": "entity.anchor", "/entities/lock": "entity.lock",
    "/entities/accept": "entity.accept", "/entities/reject": "entity.reject",
    "/entities/reclaim": "entity.reclaim", "/entities/retire": "entity.retire",
    "/entities/recover": "entity.recover", "/entities/hold": "entity.hold",
    "/entities/attend": "entity.attend", "/entities/forfeit": "entity.forfeit",
    "/entities/status": "entity.status", "/entities/history": "entity.history",
    "/entities/fork": "entity.fork",
    "/network/pricing": "network.pricing.current", "/network/pricing/update": "network.pricing.update",
}


class SettlementError(ValueError):
    def __init__(self, code: str, status: int = 400):
        super().__init__(code)
        self.code = code
        self.status = status


def require(condition, code, status=400):
    if not condition:
        raise SettlementError(code, status)


def exact(value, required, optional=()):
    require(type(value) is dict, "record-required")
    require(set(required) <= value.keys() <= set(required) | set(optional), "record-fields-invalid")
    return value


def identifier(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}", value), "identifier-invalid")
    return value


def passport_id(value):
    require(type(value) is str and re.fullmatch(r"prid:v1:user:[0-9a-f]{64}", value), "passport-id-invalid")
    return value


def digest_id(value):
    require(type(value) is str and re.fullmatch(r"sha256:256:[0-9a-f]{64}", value), "digest-invalid")
    return value


def integer(value, minimum=0, maximum=SAFE_INTEGER):
    require(type(value) is int and minimum <= value <= maximum, "integer-invalid")
    return value


def units(value, allow_zero=False):
    require(type(value) is str and re.fullmatch(r"0|[1-9][0-9]{0,18}", value), "amount-invalid")
    parsed = int(value)
    require((0 if allow_zero else 1) <= parsed <= MAX_UNITS, "amount-out-of-range")
    return parsed


def _wire(value, depth=0, max_depth=20):
    require(depth <= max_depth, "wire-depth-exceeded")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        integer(value, -SAFE_INTEGER)
    elif type(value) is str:
        require(len(value.encode("utf-8", errors="strict")) <= MAX_BODY_BYTES, "wire-string-too-large")
    elif type(value) is list:
        require(len(value) <= 4096, "wire-array-too-large")
        for child in value:
            _wire(child, depth + 1, max_depth)
    elif type(value) is dict:
        require(len(value) <= 128, "wire-record-too-large")
        for key, child in value.items():
            require(type(key) is str and key.isascii() and len(key) <= 128, "wire-key-invalid")
            _wire(child, depth + 1, max_depth)
    else:
        raise SettlementError("wire-type-invalid")


def canonical(value, *, max_bytes=MAX_BODY_BYTES, max_depth=20):
    require(max_bytes in (MAX_BODY_BYTES, MAX_RECOVERY_BYTES) and 20 <= max_depth <= 23, "wire-limit-invalid")
    _wire(value, max_depth=max_depth)
    # Schemas use ASCII field names, so this order matches JS UTF-16 key order.
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    require(len(encoded.encode("utf-8")) <= max_bytes, "wire-too-large")
    return encoded


def _recovery_body(body):
    return (type(body) is dict and body.get("format") in (REQUEST_FORMAT, REQUEST_FORMAT_V2)
            and body.get("action") == "wallet.operation")


def request_max_bytes(envelope):
    return MAX_RECOVERY_BYTES if type(envelope) is dict and _recovery_body(envelope.get("body")) else MAX_BODY_BYTES


def _bound_original(body):
    payload = body.get("payload")
    if type(payload) is dict and "originalRequest" in payload:
        # Recovery is not a way to admit an oversized original command, nor
        # recursively amplify another recovery envelope's allowance.
        canonical(payload["originalRequest"])


def canonical_request_body(body):
    if not _recovery_body(body):
        return canonical(body)
    _bound_original(body)
    return canonical(body, max_bytes=MAX_RECOVERY_BYTES, max_depth=22)


def canonical_request(envelope):
    limit = request_max_bytes(envelope)
    if limit == MAX_RECOVERY_BYTES:
        _bound_original(envelope["body"])
        # The current identity proof gets its own ordinary bound, just like the
        # original complete envelope. The extra 16 KiB covers outer metadata.
        if "authentication" in envelope:
            canonical(envelope["authentication"])
    return canonical(envelope, max_bytes=limit, max_depth=23 if limit == MAX_RECOVERY_BYTES else 20)


def signing_bytes(value, domain, schema):
    encoded = (canonical_request_body(value) if domain in ("particle-currency.request", "particle-currency.request.signature")
        and schema in (REQUEST_FORMAT, REQUEST_FORMAT_V2) and type(value) is dict and value.get("format") == schema else canonical(value))
    return (domain + "\0" + schema + "\0" + encoded).encode("utf-8")


def content_id(value, domain, schema):
    return "sha256:256:" + hashlib.sha256(signing_bytes(value, domain, schema)).hexdigest()


def parse_json(raw, *, max_bytes=MAX_BODY_BYTES):
    require(max_bytes in (MAX_BODY_BYTES, MAX_RECOVERY_BYTES), "wire-limit-invalid")
    require(isinstance(raw, (bytes, str)) and len(raw.encode("utf-8") if isinstance(raw, str) else raw) <= max_bytes, "request-too-large", 413)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate-json-field")
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(SettlementError("json-number-invalid")))
        canonical(value, max_bytes=max_bytes, max_depth=23 if max_bytes == MAX_RECOVERY_BYTES else 20)
        return value
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise SettlementError("json-invalid") from error
