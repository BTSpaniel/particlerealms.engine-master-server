# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bounded JSON for proof packets; signed commands retain the smaller contract."""
import json

from .contracts import SettlementError, require

MAX_PACKET_BYTES = 2097152
MAX_STRING_BYTES = 720896  # Base64 of the 540672-byte wallet.operation envelope.
MAX_NODES = 50000


def canonical_packet(value, *, maximum=MAX_PACKET_BYTES):
    require(type(maximum) is int and 0 < maximum <= 16777216, "quorum-wire-limit-invalid")
    count, size = 0, 0

    def add(amount):
        nonlocal size
        size += amount
        require(size <= maximum, "quorum-wire-too-large", 413)

    def visit(item, depth):
        nonlocal count
        count += 1
        require(depth <= 24 and count <= MAX_NODES, "quorum-wire-complexity-exceeded")
        if item is None or type(item) is bool:
            add(4 if item is None or item is True else 5)
            return
        if type(item) is int:
            require(-(2**53 - 1) <= item <= 2**53 - 1, "quorum-wire-number-invalid")
            add(len(str(item)))
        elif type(item) is str:
            require(len(item.encode("utf-8", errors="strict")) <= MAX_STRING_BYTES, "quorum-wire-string-too-large")
            add(len(json.dumps(item, ensure_ascii=False).encode()))
        elif type(item) is list:
            require(len(item) <= 4096, "quorum-wire-array-too-large")
            add(2 + max(0, len(item) - 1))
            for child in item:
                visit(child, depth + 1)
        elif type(item) is dict:
            require(len(item) <= 128, "quorum-wire-record-too-large")
            add(2 + max(0, len(item) - 1) + len(item))
            for key, child in item.items():
                require(type(key) is str and key.isascii() and 0 < len(key) <= 128, "quorum-wire-key-invalid")
                add(len(json.dumps(key).encode()))
                visit(child, depth + 1)
        else:
            raise SettlementError("quorum-wire-type-invalid")
    try:
        visit(value, 0)
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        require(len(encoded.encode()) <= maximum, "quorum-wire-too-large", 413)
        return encoded
    except (UnicodeError, RecursionError) as error:
        raise SettlementError("quorum-wire-invalid") from error


def parse_packet(raw, *, maximum=MAX_PACKET_BYTES):
    require(type(raw) in (bytes, str) and len(raw.encode() if type(raw) is str else raw) <= maximum, "quorum-request-too-large", 413)

    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate-json-field")
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(SettlementError("quorum-wire-number-invalid")))
        canonical_packet(value, maximum=maximum)
        return value
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise SettlementError("quorum-json-invalid") from error
