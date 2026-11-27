# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Engine-independent Merkle hashing and finalized application-record binding."""
import hashlib

from .contracts import content_id, digest_id, require


def merkle_hash(items):
    if not items:
        return hashlib.sha256(b"").digest()
    if len(items) == 1:
        return hashlib.sha256(b"\x00" + items[0]).digest()
    split = 1 << ((len(items) - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + merkle_hash(items[:split]) + merkle_hash(items[split:])).digest()


def merkle_aunts(values, index):
    require(type(values) is list and 1 <= len(values) <= 32
            and type(index) is int and 0 <= index < len(values), "quorum-proof-index-invalid", 503)
    if len(values) == 1:
        return []
    split = 1 << ((len(values) - 1).bit_length() - 1)
    if index < split:
        return merkle_aunts(values[:split], index) + [merkle_hash(values[split:])]
    return merkle_aunts(values[split:], index - split) + [merkle_hash(values[:split])]


def verify_records(value, ledger_id):
    if type(value) is dict:
        if "finalityReference" in value:
            reference, body = value["finalityReference"], value.get("body")
            require(type(reference) is dict and set(reference) == {"ledgerId", "requestDigest", "recordDigest"}
                    and type(body) is dict and type(body.get("format")) is str and reference["ledgerId"] == ledger_id,
                    "quorum-record-binding-invalid", 403)
            digest_id(reference["requestDigest"])
            require(reference["recordDigest"] == content_id(body, "particle-currency.quorum-record", body["format"]),
                    "quorum-record-binding-invalid", 403)
        for child in value.values():
            verify_records(child, ledger_id)
    elif type(value) is list:
        for child in value:
            verify_records(child, ledger_id)
