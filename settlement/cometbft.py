# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bounded CometBFT v0.38.26 light-client verification, not a consensus engine.

Wire encodings follow upstream types/block.go, vote.go, results.go and tx.go.
Only Ed25519 validators are accepted. A caller supplies an independently pinned
checkpoint; endpoints and a self-signed service response never establish trust.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import re
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .contracts import canonical, canonical_request, content_id, require, SettlementError, MAX_RECOVERY_BYTES
from .quorum_wire import canonical_packet, parse_packet
from .quorum_primitives import merkle_hash, verify_records as _verify_records

FORMAT = "particle-cometbft-finality-v1"
MAX_VALIDATORS = 128
MAX_STEPS = 64
MAX_BYTES = 262144
MAX_POWER = ((1 << 63) - 1) // 8
_TIME = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z$")


def _check(condition, code="quorum-proof-invalid"):
    require(condition, code, 403)


def _int(value, minimum=0, maximum=(1 << 63) - 1):
    _check(type(value) is int or type(value) is str and re.fullmatch(r"-?(?:0|[1-9][0-9]{0,18})", value))
    result = int(value)
    _check(minimum <= result <= maximum)
    return result


def _hex(value, length=32, empty=False):
    _check(type(value) is str and (empty and value == "" or re.fullmatch(r"[0-9A-Fa-f]{%d}" % (2 * length), value)))
    return bytes.fromhex(value)


def _b64(value, maximum=MAX_BYTES, length=None):
    _check(type(value) is str and len(value) <= 4 * ((maximum + 2) // 3))
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        _check(False)
    _check(len(raw) <= maximum and (length is None or len(raw) == length)
           and base64.b64encode(raw).decode() == value)
    return raw


def _varint(value):
    value &= (1 << 64) - 1
    output = bytearray()
    while value > 127:
        output.append((value & 127) | 128)
        value >>= 7
    output.append(value)
    return bytes(output)


def _number(field, value):
    return _varint(field << 3) + _varint(value) if value else b""


def _bytes(field, value, present=False):
    return _varint((field << 3) | 2) + _varint(len(value)) + value if value or present else b""


def _fixed(field, value):
    return _varint((field << 3) | 1) + struct.pack("<q", value) if value else b""


def _time(value):
    _check(type(value) is str and len(value) <= 30)
    match = _TIME.fullmatch(value)
    _check(match is not None)
    try:
        date = datetime.datetime.fromisoformat(match[1]).replace(tzinfo=datetime.timezone.utc)
        delta = date - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    except ValueError:
        _check(False)
    seconds = delta.days * 86400 + delta.seconds
    nanos = int((match[2] or "").ljust(9, "0"))
    return seconds, nanos


def _timestamp(value):
    seconds, nanos = _time(value)
    return _number(1, seconds) + _number(2, nanos)


def _millis(value):
    seconds, nanos = _time(value)
    return seconds * 1000 + nanos // 1000000


def _block_id(value):
    _check(type(value) is dict and type(value.get("parts")) is dict)
    raw = _hex(value.get("hash"), empty=True)
    parts = value["parts"]
    total, part_hash = _int(parts.get("total"), maximum=(1 << 32) - 1), _hex(parts.get("hash"), empty=True)
    _check((bool(raw) and total > 0 and bool(part_hash)) or (not raw and total == 0 and not part_hash))
    return _bytes(1, raw) + _bytes(2, _number(1, total) + _bytes(2, part_hash), present=True)


def header_hash(header):
    _check(type(header) is dict and type(header.get("version")) is dict)
    version = header["version"]
    _check(type(header.get("chain_id")) is str and 0 < len(header["chain_id"].encode()) <= 50)
    fields = [_number(1, _int(version.get("block"))) + _number(2, _int(version.get("app", "0"))),
              _bytes(1, header["chain_id"].encode()), _number(1, _int(header.get("height"), 1)),
              _timestamp(header.get("time")), _block_id(header.get("last_block_id"))]
    for name in ("last_commit_hash", "data_hash", "validators_hash", "next_validators_hash", "consensus_hash", "app_hash", "last_results_hash", "evidence_hash", "proposer_address"):
        fields.append(_bytes(1, _hex(header.get(name), 20 if name == "proposer_address" else 32,
                                   empty=name not in ("validators_hash", "next_validators_hash", "consensus_hash", "proposer_address"))))
    return merkle_hash(fields)


def vote_sign_bytes(chain_id, height, round_number, block_id, timestamp):
    """Canonical precommit protobuf, with its unsigned varint length prefix."""
    block = _block_id(block_id) if block_id is not None else b""
    body = (_number(1, 2) + _fixed(2, _int(height, 1)) + _fixed(3, _int(round_number, maximum=(1 << 31) - 1))
            + _bytes(4, block) + _bytes(5, _timestamp(timestamp), present=True) + _bytes(6, chain_id.encode()))
    return _varint(len(body)) + body


def validators_hash(values):
    _check(type(values) is list and 1 <= len(values) <= MAX_VALIDATORS)
    encoded, members, total, previous = [], {}, 0, None
    for value in values:
        _check(type(value) is dict and type(value.get("pub_key")) is dict)
        key = value["pub_key"]
        _check(key.get("type") == "tendermint/PubKeyEd25519")
        raw = _b64(key.get("value"), 32, 32)
        address = _hex(value.get("address"), 20)
        _check(address == hashlib.sha256(raw).digest()[:20] and address not in members)
        power = _int(value.get("voting_power"), 1, MAX_POWER)
        order = (-power, address)
        _check(previous is None or previous < order)
        previous = order
        total += power
        _check(total <= MAX_POWER)
        members[address] = (raw, power)
        encoded.append(_bytes(1, _bytes(1, raw)) + _number(2, power))
    return merkle_hash(encoded), members, total


def _light_block(value, chain_id, now_ms, verify_commit=True):
    _check(type(value) is dict)
    signed = value.get("signedHeader") if verify_commit else {"header": value.get("header")}
    _check(type(signed) is dict and type(signed.get("header")) is dict)
    header = signed["header"]
    digest = header_hash(header)
    _check(header["chain_id"] == chain_id and _int(header["version"]["block"]) == 11)
    _check(0 <= _millis(header["time"]) <= now_ms + 30000, "quorum-header-time-invalid")
    current, members, total = validators_hash(value.get("validatorSet"))
    next_hash, next_members, next_total = validators_hash(value.get("nextValidatorSet"))
    _check(current == _hex(header["validators_hash"]) and next_hash == _hex(header["next_validators_hash"]), "quorum-validator-hash-invalid")
    signed_addresses = set()
    if verify_commit:
        commit = signed.get("commit")
        _check(type(commit) is dict and _int(commit.get("height"), 1) == _int(header["height"], 1))
        round_number = _int(commit.get("round"), maximum=(1 << 31) - 1)
        _check(type(commit.get("block_id")) is dict and _hex(commit["block_id"].get("hash")) == digest, "quorum-commit-block-invalid")
        _block_id(commit["block_id"])
        signatures = commit.get("signatures")
        _check(type(signatures) is list and len(signatures) == len(members))
        power = 0
        for (address, (key, weight)), signature in zip(members.items(), signatures):
            _check(type(signature) is dict and signature.get("block_id_flag") in (1, 2, 3))
            flag = signature["block_id_flag"]
            if flag == 1:
                _check(signature.get("validator_address") == "" and signature.get("signature") in (None, ""))
                continue
            _check(_hex(signature.get("validator_address"), 20) == address)
            stamp = signature.get("timestamp")
            message = vote_sign_bytes(chain_id, _int(commit["height"]), round_number, commit["block_id"] if flag == 2 else None, stamp)
            try:
                Ed25519PublicKey.from_public_bytes(key).verify(_b64(signature.get("signature"), 64, 64), message)
            except (InvalidSignature, ValueError):
                _check(False, "quorum-signature-invalid")
            if flag == 2:
                power += weight
                signed_addresses.add(address)
        _check(power * 3 > total * 2, "quorum-insufficient-power")
    return {"header": header, "hash": digest, "height": _int(header["height"]), "time": _time(header["time"]),
            "nextMembers": next_members, "nextTotal": next_total, "signers": signed_addresses,
            "validatorSet": value["validatorSet"], "nextValidatorSet": value["nextValidatorSet"]}


def result_bytes(value):
    _check(type(value) is dict and set(value) == {"code", "data", "gas_wanted", "gas_used"})
    return (_number(1, _int(value["code"], maximum=(1 << 32) - 1)) + _bytes(2, _b64(value["data"]))
            + _number(5, _int(value["gas_wanted"], -(1 << 63))) + _number(6, _int(value["gas_used"], -(1 << 63))))


def verify_merkle(value, leaf, expected_root):
    index, total = _int(value.get("index")), _int(value.get("total"), 1, 1000000)
    _check(index < total and type(value.get("aunts")) is list and len(value["aunts"]) <= 32)
    aunts = [_b64(aunt, 32, 32) for aunt in value["aunts"]]

    def walk(position, count, remaining):
        if count == 1:
            _check(position == 0 and not remaining)
            return hashlib.sha256(b"\x00" + leaf).digest()
        _check(bool(remaining))
        split = 1 << ((count - 1).bit_length() - 1)
        root = walk(position, split, remaining[:-1]) if position < split else walk(position - split, count - split, remaining[:-1])
        return hashlib.sha256(b"\x01" + (root + remaining[-1] if position < split else remaining[-1] + root)).digest()

    _check(walk(index, total, aunts) == expected_root, "quorum-inclusion-invalid")


def _verify_finality(proof, trust, transaction_bytes, expected_result_bytes, now_ms):
    """Verify exact transaction and deterministic result bytes; return a new trust head.

    Trust may advance only to this returned checkpoint. Initial trust is pinned
    outside this function. An expired anchor requires explicit operator repinning.
    """
    _check(type(proof) is dict and proof.get("format") == FORMAT)
    _check(type(transaction_bytes) is bytes and len(transaction_bytes) <= MAX_RECOVERY_BYTES
           and type(expected_result_bytes) is bytes and len(expected_result_bytes) <= MAX_BYTES)
    if len(transaction_bytes) > MAX_BYTES:
        command = parse_packet(transaction_bytes, maximum=MAX_RECOVERY_BYTES)
        _check(command.get("body", {}).get("action") == "wallet.operation"
               and canonical_request(command).encode() == transaction_bytes, "quorum-transaction-mismatch")
    _check(type(trust) is dict and type(trust.get("chainId")) is str and 0 < len(trust["chainId"].encode()) <= 50)
    _check(type(trust.get("genesisHash")) is str and re.fullmatch(r"sha256:256:[0-9a-f]{64}", trust["genesisHash"]))
    now_ms = _int(now_ms)
    period = _int(trust.get("trustingPeriodMs"), 1, 366 * 86400000)
    anchor = _light_block(proof.get("trusted"), trust["chainId"], now_ms, False)
    _check(anchor["height"] == _int(trust.get("trustedHeight"), 1)
           and "sha256:256:" + anchor["hash"].hex() == trust.get("trustedHash")
           and _millis(anchor["header"]["time"]) == _int(trust.get("trustedAt")), "quorum-trust-pin-mismatch")
    _check(_millis(anchor["header"]["time"]) + period > now_ms, "quorum-trust-expired")
    steps = proof.get("headers")
    _check(type(steps) is list and 1 <= len(steps) <= MAX_STEPS)
    verified, previous = {anchor["height"]: anchor}, anchor
    for value in steps:
        current = _light_block(value, trust["chainId"], now_ms)
        _check(current["height"] > previous["height"] and current["time"] > previous["time"], "quorum-header-order-invalid")
        if current["height"] == previous["height"] + 1:
            _check(current["header"]["validators_hash"].lower() == previous["header"]["next_validators_hash"].lower()
                   and _hex(current["header"]["last_block_id"]["hash"]) == previous["hash"], "quorum-header-link-invalid")
        else:
            overlap = sum(weight for address, (_, weight) in previous["nextMembers"].items() if address in current["signers"])
            _check(overlap * 3 > previous["nextTotal"], "quorum-trust-overlap-insufficient")
        verified[current["height"]] = current
        previous = current
    transaction, result = proof.get("transaction"), proof.get("result")
    _check(type(transaction) is dict and type(result) is dict)
    height = _int(transaction.get("height"), 1)
    _check(height == _int(result.get("height"), 1) and _int(transaction.get("index")) == _int(result.get("index"))
           and _int(transaction.get("total"), 1) == _int(result.get("total"), 1)
           and height in verified and height + 1 in verified, "quorum-result-binding-invalid")
    _check(_b64(transaction.get("bytes"), MAX_RECOVERY_BYTES) == transaction_bytes, "quorum-transaction-mismatch")
    execution = result.get("execTxResult")
    encoded_result = result_bytes(execution)
    _check(_b64(execution["data"]) == expected_result_bytes, "quorum-result-mismatch")
    verify_merkle(transaction, hashlib.sha256(transaction_bytes).digest(), _hex(verified[height]["header"]["data_hash"]))
    verify_merkle(result, encoded_result, _hex(verified[height + 1]["header"]["last_results_hash"]))
    return {"height": previous["height"], "hash": "sha256:256:" + previous["hash"].hex(),
            "trustedAt": _millis(previous["header"]["time"]), "header": previous["header"],
            "validatorSet": previous["validatorSet"], "nextValidatorSet": previous["nextValidatorSet"]}


def verify_finality(proof, trust, transaction_bytes, expected_result_bytes, now_ms):
    try:
        canonical_packet(proof)
        return _verify_finality(proof, trust, transaction_bytes, expected_result_bytes, now_ms)
    except SettlementError:
        raise
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as error:
        raise SettlementError("quorum-proof-invalid", 403) from error


def verify_currency_response(response, trust, request, ledger_id, now_ms):
    """Bind the application contract to both consensus inclusions."""
    try:
        _check(type(response) is dict and set(response) == {"body", "finality"} and type(request) is dict)
        body, command = response["body"], request["body"]
        _check(type(body) is dict and set(body) == {"format", "ledgerId", "requestId", "requestDigest", "action", "result", "executedAt"}
               and body["format"] == "particle-currency-quorum-result-v1" and command["format"] == "particle-currency-request-v2"
               and body["ledgerId"] == command["ledgerId"] == ledger_id and body["requestId"] == command["requestId"]
               and body["action"] == command["action"] and body["requestDigest"] == content_id(command, "particle-currency.request", command["format"]),
               "quorum-response-binding-invalid")
        proof = response["finality"]
        checkpoint = verify_finality(proof, trust, canonical_request(request).encode(), canonical(body).encode(), now_ms)
        _check(_int(proof["result"]["execTxResult"]["code"]) == 0, "quorum-request-rejected")
        height = _int(proof["transaction"]["height"])
        headers = [proof["trusted"]["header"]] + [item["signedHeader"]["header"] for item in proof["headers"]]
        header = next(item for item in headers if _int(item["height"]) == height)
        _check(type(body["executedAt"]) is int and body["executedAt"] == _millis(header["time"]), "quorum-execution-time-invalid")
        _verify_records(body["result"], ledger_id)
        return {"result": body["result"], "checkpoint": checkpoint, "executedAt": body["executedAt"]}
    except SettlementError:
        raise
    except (KeyError, TypeError, ValueError, StopIteration, RecursionError) as error:
        raise SettlementError("quorum-proof-invalid", 403) from error


def verify_quorum_report(envelope, trust, expected_ledger_id, now_ms):
    """Registry hook. A finalized supply query authenticates its nested report."""
    try:
        _check(type(envelope) is dict and set(envelope) == {"body", "quorum"})
        packet = envelope["quorum"]
        _check(type(packet) is dict and set(packet) == {"request", "response"})
        verified = verify_currency_response(packet["response"], trust, packet["request"], expected_ledger_id, now_ms)
        request = packet["request"]["body"]
        body = envelope["body"]
        _check(request["action"] == "wallet.supplyReport" and body["ledgerId"] == expected_ledger_id
               and body["format"] == "particle-supply-report-v2"
               and canonical(verified["result"]["report"]["body"]) == canonical(body), "quorum-report-binding-invalid")
        return True
    except (SettlementError, KeyError, TypeError, ValueError, RecursionError):
        return False
