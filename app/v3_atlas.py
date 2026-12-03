# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Bounded, signed, in-memory TTL advertisements for optional V3 Atlas discovery."""

from __future__ import annotations

import hashlib
import hmac
import time

from cryptography.hazmat.primitives.asymmetric import ec

from .canonical import canonical_json_bytes
from .config import Config
from .metrics import Metrics
from .session_crypto import verify_signature


ATLAS_FORMAT = "particle-atlas-advertisement/3"
ATLAS_FIELDS = {
    "format", "advertisementId", "scopeTag", "issuedAt", "expiresAt",
    "issuerKeyId", "issuerPublicKeyHex", "ciphertextHex", "signatureHex",
}


class AtlasValidationError(ValueError):
    pass


def _is_hex(value: object, length: int | None = None) -> bool:
    if not isinstance(value, str) or len(value) % 2:
        return False
    if length is not None and len(value) != length * 2:
        return False
    try:
        return len(bytes.fromhex(value)) == (length if length is not None else len(value) // 2)
    except ValueError:
        return False


def _unsigned_id_body(record: dict) -> dict:
    return {key: value for key, value in record.items() if key not in {"advertisementId", "signatureHex"}}


def _signed_body(record: dict) -> dict:
    return {key: value for key, value in record.items() if key != "signatureHex"}


def validate_atlas_advertisement(record: dict, config: Config, now: int | None = None) -> dict:
    if not isinstance(record, dict) or set(record) != ATLAS_FIELDS:
        raise AtlasValidationError("Atlas advertisement fields are invalid")
    current = int(time.time() if now is None else now)
    if record.get("format") != ATLAS_FORMAT:
        raise AtlasValidationError("Atlas advertisement format is invalid")
    scope_tag = record.get("scopeTag")
    if not _is_hex(scope_tag, 32) or scope_tag != scope_tag.lower():
        raise AtlasValidationError("Atlas scopeTag must be lowercase SHA-256 hex")
    public_key_hex = record.get("issuerPublicKeyHex")
    if not _is_hex(public_key_hex, 65):
        raise AtlasValidationError("Atlas issuer key is invalid")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(public_key_hex))
    except ValueError as exc:
        raise AtlasValidationError("Atlas issuer key is not a P-256 point") from exc
    key_id = hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()
    if not hmac.compare_digest(str(record.get("issuerKeyId", "")), key_id):
        raise AtlasValidationError("Atlas issuerKeyId does not match its key")
    issued_at = record.get("issuedAt")
    expires_at = record.get("expiresAt")
    if (
        not isinstance(issued_at, int) or isinstance(issued_at, bool)
        or not isinstance(expires_at, int) or isinstance(expires_at, bool)
        or issued_at > current + 30
        or expires_at <= current
        or expires_at <= issued_at
        or expires_at - issued_at > config.v3_atlas_max_ttl_seconds
    ):
        raise AtlasValidationError("Atlas advertisement lifetime is invalid")
    ciphertext_hex = record.get("ciphertextHex")
    if not _is_hex(ciphertext_hex) or len(ciphertext_hex) // 2 > config.v3_max_atlas_payload_bytes:
        raise AtlasValidationError("Atlas ciphertext is invalid or too large")
    expected_id = hashlib.sha256(canonical_json_bytes(_unsigned_id_body(record))).hexdigest()
    if not hmac.compare_digest(str(record.get("advertisementId", "")), expected_id):
        raise AtlasValidationError("Atlas advertisementId does not match its content")
    signature_hex = record.get("signatureHex")
    if not _is_hex(signature_hex, 64) or not verify_signature(
        bytes.fromhex(public_key_hex), canonical_json_bytes(_signed_body(record)), bytes.fromhex(signature_hex),
    ):
        raise AtlasValidationError("Atlas signature is invalid")
    return record


class V3AtlasStore:
    """Finite ephemeral store. Restarting the process intentionally removes every record."""

    def __init__(self, config: Config, metrics: Metrics):
        self.config = config
        self.metrics = metrics
        self._records: dict[str, dict] = {}
        self._scopes: dict[str, set[str]] = {}

    def publish(self, record: dict, *, expected_key_hex: str, now: int | None = None) -> bool:
        current = int(time.time() if now is None else now)
        self.prune(current)
        validated = validate_atlas_advertisement(record, self.config, current)
        if not hmac.compare_digest(validated["issuerPublicKeyHex"], expected_key_hex):
            raise AtlasValidationError("Atlas publisher does not match its admission grant")
        advertisement_id = validated["advertisementId"]
        if advertisement_id in self._records:
            return False
        scope = validated["scopeTag"]
        if len(self._records) >= self.config.v3_max_atlas_records:
            raise AtlasValidationError("Atlas global capacity is full")
        scope_records = self._scopes.get(scope)
        if scope_records is not None and len(scope_records) >= self.config.v3_max_atlas_records_per_scope:
            raise AtlasValidationError("Atlas scope capacity is full")
        # Multi-record scopes always retain at least one slot for another issuer.
        issuer_scope_limit = min(
            self.config.v3_max_atlas_records_per_issuer_per_scope,
            max(1, self.config.v3_max_atlas_records_per_scope - 1),
        )
        issuer_scope_records = sum(
            self._records[item]["issuerKeyId"] == validated["issuerKeyId"]
            for item in scope_records or ()
            if item in self._records
        )
        if issuer_scope_records >= issuer_scope_limit:
            raise AtlasValidationError("Atlas issuer scope capacity is full")
        if scope_records is None:
            scope_records = set()
            self._scopes[scope] = scope_records
        self._records[advertisement_id] = validated
        scope_records.add(advertisement_id)
        self.metrics.increment("v3_atlas_publications")
        self.metrics.gauge("v3_atlas_records", len(self._records))
        return True

    def query(self, scope_tag: str, *, now: int | None = None) -> list[dict]:
        current = int(time.time() if now is None else now)
        if not _is_hex(scope_tag, 32) or scope_tag != scope_tag.lower():
            raise AtlasValidationError("Atlas scopeTag must be lowercase SHA-256 hex")
        self.prune(current)
        records = [self._records[item] for item in sorted(self._scopes.get(scope_tag, ())) if item in self._records]
        self.metrics.increment("v3_atlas_queries")
        return records[: self.config.v3_max_atlas_records_per_scope]

    def prune(self, now: int | None = None) -> int:
        current = int(time.time() if now is None else now)
        expired = [key for key, record in self._records.items() if record["expiresAt"] <= current]
        for advertisement_id in expired:
            record = self._records.pop(advertisement_id)
            scope_records = self._scopes.get(record["scopeTag"])
            if scope_records is not None:
                scope_records.discard(advertisement_id)
                if not scope_records:
                    self._scopes.pop(record["scopeTag"], None)
        if expired:
            self.metrics.increment("v3_atlas_expirations", len(expired))
        self.metrics.gauge("v3_atlas_records", len(self._records))
        return len(expired)

    def count(self) -> int:
        return len(self._records)
