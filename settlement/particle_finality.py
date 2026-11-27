# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Versioned first-party consensus wire contract and bounded finality verifier.

V1 has four immutable, equally weighted Ed25519 validators. A certificate needs
three distinct validators. No endpoint, operator registration or ledger label
can replace the explicitly pinned consensus genesis. Results at H are committed
by the certified header at H+1; an HTTP response alone never establishes finality.
"""
from __future__ import annotations

import base64
import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .contracts import (SettlementError, canonical, canonical_request, content_id, digest_id,
                        exact, integer, require, MAX_RECOVERY_BYTES)
from .quorum_primitives import merkle_hash, merkle_aunts, verify_records
from .quorum_wire import canonical_packet

PROTOCOL = "particle-bft-v1"
GENESIS_FORMAT = "particle-bft-genesis-v1"
HEADER_FORMAT = "particle-bft-header-v1"
FORMAT = "particle-bft-finality-v1"
MAX_BLOCK_BYTES = 1048576
MAX_BLOCK_TRANSACTIONS = 32
DOMAINS = {"particle-bft-vote-v1": "particle-bft.vote",
           "particle-bft-proposal-v1": "particle-bft.proposal",
           "particle-bft-transport-v1": "particle-bft.transport"}


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def unb64(value, maximum=MAX_RECOVERY_BYTES):
    require(type(value) is str and len(value) <= 4 * ((maximum + 2) // 3), "particle-bft-base64-invalid")
    try:
        raw = base64.b64decode(value, validate=True)
        require(len(raw) <= maximum and b64(raw) == value, "particle-bft-base64-invalid")
        return raw
    except (ValueError, TypeError) as error:
        raise SettlementError("particle-bft-base64-invalid") from error


def _public(value):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value), "particle-bft-validator-invalid")
    return value


def _object_bytes(value, domain):
    return (domain + "\0" + value["format"] + "\0" + canonical_packet(value)).encode()


def validate_genesis(value):
    exact(value, {"format", "chainId", "ledgerId", "configurationHash", "initialAppHash", "genesisTimeMs", "validators"})
    require(value["format"] == GENESIS_FORMAT and type(value["chainId"]) is str
            and 1 <= len(value["chainId"].encode()) <= 50, "particle-bft-genesis-invalid")
    for name in ("ledgerId", "configurationHash", "initialAppHash"):
        digest_id(value[name])
    integer(value["genesisTimeMs"])
    members = value["validators"]
    require(type(members) is list and len(members) == 4 and members == sorted(set(_public(key) for key in members)),
            "particle-bft-membership-invalid")
    return value


def genesis_hash(value):
    validate_genesis(value)
    return "sha256:256:" + hashlib.sha256(_object_bytes(value, "particle-bft.genesis")).hexdigest()


def validate_trust(value, now_ms=None):
    exact(value, {"protocol", "chainId", "genesisHash", "genesis", "trustedHeight", "trustedHash", "trustedAt", "trustingPeriodMs"}, {"mode"})
    require(value["protocol"] == PROTOCOL and value.get("mode", "quorum") == "quorum", "particle-bft-protocol-invalid")
    genesis = validate_genesis(value["genesis"])
    require(value["chainId"] == genesis["chainId"] and value["genesisHash"] == genesis_hash(genesis), "particle-bft-genesis-mismatch")
    integer(value["trustedHeight"]); digest_id(value["trustedHash"]); integer(value["trustedAt"])
    integer(value["trustingPeriodMs"], 1, 366 * 86400000)
    require(value["trustedAt"] + value["trustingPeriodMs"] <= 2**53 - 1, "particle-bft-trust-time-invalid")
    require(value["trustedAt"] >= genesis["genesisTimeMs"], "particle-bft-trust-time-invalid")
    if value["trustedHeight"] == 0:
        require(value["trustedHash"] == value["genesisHash"] and value["trustedAt"] == genesis["genesisTimeMs"], "particle-bft-trust-pin-invalid")
    if now_ms is not None:
        integer(now_ms)
        require(value["trustedAt"] <= now_ms + 30000 and now_ms < value["trustedAt"] + value["trustingPeriodMs"],
                "quorum-trust-expired", 403)
    return value


def validate_header(header, genesis):
    exact(header, {"format", "chainId", "genesisHash", "ledgerId", "height", "timeMs", "parentHash", "parentAppHash", "parentResultsHash", "transactionsHash", "transactionCount"})
    require(header["format"] == HEADER_FORMAT and header["chainId"] == genesis["chainId"]
            and header["genesisHash"] == genesis_hash(genesis) and header["ledgerId"] == genesis["ledgerId"], "particle-bft-header-context-invalid")
    integer(header["height"], 1); integer(header["timeMs"], genesis["genesisTimeMs"] + 1)
    integer(header["transactionCount"], 0, MAX_BLOCK_TRANSACTIONS)
    for name in ("parentHash", "parentAppHash", "parentResultsHash", "transactionsHash"):
        digest_id(header[name])
    if header["height"] == 1:
        require(header["parentHash"] == header["genesisHash"] and header["parentAppHash"] == genesis["initialAppHash"]
                and header["parentResultsHash"] == "sha256:256:" + merkle_hash([]).hex(), "particle-bft-first-parent-invalid")
    return header


def header_hash(header):
    require(type(header) is dict and header.get("format") == HEADER_FORMAT, "particle-bft-header-invalid")
    return "sha256:256:" + hashlib.sha256(_object_bytes(header, "particle-bft.header")).hexdigest()


def validate_block(block, genesis):
    canonical_packet(block)
    exact(block, {"header", "transactions"})
    header = validate_header(block["header"], genesis)
    encoded = block["transactions"]
    require(type(encoded) is list and len(encoded) == header["transactionCount"], "particle-bft-transactions-invalid")
    raw = [unb64(value) for value in encoded]
    require(all(raw) and sum(map(len, raw)) <= MAX_BLOCK_BYTES, "particle-bft-block-too-large")
    require(header["transactionsHash"] == "sha256:256:" + merkle_hash(raw).hex(), "particle-bft-transaction-root-invalid")
    return raw


def message_bytes(body):
    require(type(body) is dict and body.get("format") in DOMAINS, "particle-bft-message-format-invalid")
    return _object_bytes(body, DOMAINS[body["format"]])


def sign_message(body, key):
    return {"body": body, "signature": key.sign(message_bytes(body)).hex()}


def verify_message(envelope, genesis, kind=None):
    canonical_packet(envelope)
    exact(envelope, {"body", "signature"})
    body = envelope["body"]
    require(type(body) is dict and body.get("validator") in genesis["validators"]
            and body.get("chainId") == genesis["chainId"] and body.get("genesisHash") == genesis_hash(genesis), "particle-bft-message-context-invalid", 403)
    if kind is not None:
        require(body.get("format") == kind, "particle-bft-message-format-invalid")
    signature = envelope["signature"]
    require(type(signature) is str and re.fullmatch(r"[0-9a-f]{128}", signature), "particle-bft-signature-invalid", 403)
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(body["validator"])).verify(bytes.fromhex(signature), message_bytes(body))
    except (InvalidSignature, ValueError) as error:
        raise SettlementError("particle-bft-signature-invalid", 403) from error
    return body


def verify_votes(votes, genesis, height, round, step, block_id):
    require(type(votes) is list and 3 <= len(votes) <= 4, "particle-bft-quorum-required", 403)
    integer(height, 1); integer(round)
    require(step in ("prevote", "precommit"), "particle-bft-vote-step-invalid")
    if block_id is not None:
        digest_id(block_id)
    seen = set()
    for vote in votes:
        body = verify_message(vote, genesis, "particle-bft-vote-v1")
        exact(body, {"format", "chainId", "genesisHash", "height", "round", "step", "blockId", "validator"})
        require(type(body["height"]) is int and type(body["round"]) is int
                and (body["height"], body["round"], body["step"], body["blockId"]) == (height, round, step, block_id)
                and body["validator"] not in seen, "particle-bft-vote-conflict", 403)
        seen.add(body["validator"])
    return votes


def verify_certificate(header, certificate, genesis):
    validate_header(header, genesis)
    exact(certificate, {"round", "votes"})
    verify_votes(certificate["votes"], genesis, header["height"], integer(certificate["round"]), "precommit", header_hash(header))


def result_bytes(result):
    require(type(result) is dict, "particle-bft-result-invalid")
    code = integer(result.get("code", 0), 0, 2**32 - 1)
    data = result.get("data", b"")
    if type(data) is bytes:
        require(len(data) <= MAX_RECOVERY_BYTES, "particle-bft-result-too-large")
        data = b64(data)
    else:
        unb64(data)
    return canonical_packet({"code": code, "data": data}).encode()


def _inclusion(proof, leaf, root, count):
    require(type(proof["index"]) is int and type(proof["total"]) is int
            and proof["total"] == count and 1 <= count <= 32 and 0 <= proof["index"] < count, "particle-bft-proof-index-invalid")
    aunts = proof["aunts"]
    require(type(aunts) is list and len(aunts) <= 5
            and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) for value in aunts), "particle-bft-proof-path-invalid")
    def root_at(index, total, remaining):
        if total == 1:
            require(not remaining, "particle-bft-proof-path-invalid")
            return hashlib.sha256(b"\0" + leaf).digest()
        require(remaining, "particle-bft-proof-path-invalid")
        split = 1 << ((total - 1).bit_length() - 1)
        sibling = bytes.fromhex(remaining[-1])
        if index < split:
            return hashlib.sha256(b"\1" + root_at(index, split, remaining[:-1]) + sibling).digest()
        return hashlib.sha256(b"\1" + sibling + root_at(index - split, total - split, remaining[:-1])).digest()
    require("sha256:256:" + root_at(proof["index"], count, aunts).hex() == root, "particle-bft-proof-root-invalid", 403)


def build_proof(block, certificate, following, following_certificate, index, results):
    transactions = [unb64(value) for value in block["transactions"]]
    require(type(index) is int and 0 <= index < len(transactions) and len(results) == len(transactions), "particle-bft-results-invalid")
    leaves = [result_bytes(value) for value in results]
    import json
    return {"format": FORMAT, "block": {"header": block["header"], "certificate": certificate},
            "next": {"header": following["header"], "certificate": following_certificate},
            "transaction": {"index": index, "total": len(transactions), "bytes": b64(transactions[index]),
                            "aunts": [value.hex() for value in merkle_aunts(transactions, index)]},
            "result": {"index": index, "total": len(results), "execution": json.loads(leaves[index]),
                       "aunts": [value.hex() for value in merkle_aunts(leaves, index)]}}


def verify_finality(proof, trust, transaction_bytes, expected_result_bytes, now_ms):
    try:
        canonical_packet(proof)
        validate_trust(trust, now_ms)
        exact(proof, {"format", "block", "next", "transaction", "result"})
        require(proof["format"] == FORMAT, "particle-bft-proof-format-invalid")
        genesis = trust["genesis"]
        for item in (proof["block"], proof["next"]):
            exact(item, {"header", "certificate"})
            verify_certificate(item["header"], item["certificate"], genesis)
            header = item["header"]
            require(trust["trustedHeight"] <= header["height"] and trust["trustedAt"] <= header["timeMs"] <= now_ms + 30000,
                    "particle-bft-proof-time-invalid", 403)
            if header["height"] == trust["trustedHeight"]:
                require(header_hash(header) == trust["trustedHash"] and header["timeMs"] == trust["trustedAt"], "particle-bft-trust-pin-invalid", 403)
        first, next_header = proof["block"]["header"], proof["next"]["header"]
        require(next_header["height"] == first["height"] + 1 and next_header["parentHash"] == header_hash(first)
                and next_header["timeMs"] > first["timeMs"], "particle-bft-proof-link-invalid", 403)
        tx, result = proof["transaction"], proof["result"]
        exact(tx, {"index", "total", "bytes", "aunts"}); exact(result, {"index", "total", "execution", "aunts"})
        exact(result["execution"], {"code", "data"})
        require(unb64(tx["bytes"]) == transaction_bytes and result["index"] == tx["index"]
                and result["execution"]["code"] == 0 and unb64(result["execution"]["data"]) == expected_result_bytes,
                "particle-bft-proof-value-invalid", 403)
        _inclusion(tx, transaction_bytes, first["transactionsHash"], first["transactionCount"])
        _inclusion(result, result_bytes(result["execution"]), next_header["parentResultsHash"], first["transactionCount"])
        return {"height": next_header["height"], "hash": header_hash(next_header), "trustedAt": next_header["timeMs"]}
    except SettlementError:
        raise
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as error:
        raise SettlementError("particle-bft-proof-invalid", 403) from error


def verify_currency_response(response, trust, request, ledger_id, now_ms):
    try:
        exact(response, {"body", "finality"})
        body, command = response["body"], request["body"]
        exact(body, {"format", "ledgerId", "requestId", "requestDigest", "action", "result", "executedAt"})
        require(body["format"] == "particle-currency-quorum-result-v1" and command["format"] == "particle-currency-request-v2"
                and body["ledgerId"] == command["ledgerId"] == ledger_id == trust["genesis"]["ledgerId"]
                and body["requestId"] == command["requestId"] and body["action"] == command["action"]
                and body["requestDigest"] == content_id(command, "particle-currency.request", command["format"]), "quorum-response-binding-invalid", 403)
        checkpoint = verify_finality(response["finality"], trust, canonical_request(request).encode(), canonical(body).encode(), now_ms)
        require(type(body["executedAt"]) is int and body["executedAt"] == response["finality"]["block"]["header"]["timeMs"], "quorum-execution-time-invalid", 403)
        verify_records(body["result"], ledger_id)
        return {"result": body["result"], "checkpoint": checkpoint, "executedAt": body["executedAt"]}
    except SettlementError:
        raise
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as error:
        raise SettlementError("particle-bft-proof-invalid", 403) from error
