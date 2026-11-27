# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Explicit consensus-protocol selection; a proof never chooses its own trust."""
from .contracts import SettlementError, canonical, require


def verify_currency_response(response, trust, request, ledger_id, now_ms):
    require(type(trust) is dict, "quorum-trust-invalid", 403)
    protocol = trust.get("protocol")
    if protocol == "particle-bft-v1":
        from .particle_finality import verify_currency_response as verify
    else:
        require(protocol is None, "quorum-protocol-unsupported", 403)
        from .cometbft import verify_currency_response as verify
    return verify(response, trust, request, ledger_id, now_ms)


def verify_quorum_report(envelope, trust, expected_ledger_id, now_ms):
    try:
        require(type(envelope) is dict and set(envelope) == {"body", "quorum"}, "quorum-report-invalid")
        packet = envelope["quorum"]
        require(type(packet) is dict and set(packet) == {"request", "response"}, "quorum-report-invalid")
        verified = verify_currency_response(packet["response"], trust, packet["request"], expected_ledger_id, now_ms)
        body, request = envelope["body"], packet["request"]["body"]
        require(request["action"] == "wallet.supplyReport" and body["ledgerId"] == expected_ledger_id
                and body["format"] == "particle-supply-report-v2"
                and canonical(verified["result"]["report"]["body"]) == canonical(body), "quorum-report-binding-invalid")
        return True
    except (SettlementError, KeyError, TypeError, ValueError, RecursionError):
        return False
