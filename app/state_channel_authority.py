# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Verify existing Realm authority leases and explicitly issuer-approved bindings."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
import time

from .canonical import canonical_json_bytes
from .session_crypto import _load_public_key, verify_signature


LEASE_FORMAT = "realm-authority-lease-v1"
BINDING_FORMAT = "particle-state-channel-authority-binding/1"
PUBLICATION_FORMAT = "particle-state-channel-publication/1"
REALM_ID = re.compile(r"^prid:v1:([a-z][a-z0-9-]{0,31}):[0-9a-f]{64}$")
MAX_SAFE_INTEGER = 9007199254740991
REALM_TYPES = frozenset({"user", "navi", "agent", "organization", "device", "realm", "branch", "object", "recipe", "skill", "asset", "publication", "checkpoint", "membership"})
AUTHORITY_POLICIES = frozenset({"owner", "host", "object", "zone", "shared", "deterministic", "delegated", "server-authoritative"})


class AuthorityProofError(ValueError):
    """The proof cannot authorize this logical channel and browser identity."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AuthorityProofError(message)


def _integer(value) -> bool:
    return type(value) is int and 0 <= value <= MAX_SAFE_INTEGER


def _key(value: str) -> bytes:
    _require(isinstance(value, str) and len(value) == 130, "authority public key is invalid")
    try:
        raw = bytes.fromhex(value)
        _load_public_key(raw)
        return raw
    except ValueError as exc:
        raise AuthorityProofError("authority public key is invalid") from exc


def _verify(key: bytes, value: bytes, signature: str) -> bool:
    try:
        return isinstance(signature, str) and len(signature) == 128 and verify_signature(key, value, bytes.fromhex(signature))
    except ValueError:
        return False


def key_controlled_realm_id(holder_type: str, public_key: bytes) -> str:
    control = {"keyAlgorithm": "ECDSA-P256-SHA256", "fingerprint": hashlib.sha256(public_key).hexdigest(),
               "publicKeyHex": public_key.hex()}
    value = b"realm-network.identity\x00prid-v1\x00" + canonical_json_bytes({"type": holder_type, "control": control})
    return f"prid:v1:{holder_type}:{hashlib.sha256(value).hexdigest()}"


@dataclass(frozen=True)
class VerifiedChannelAuthority:
    realm_id: str
    lease_id: str
    holder_key: bytes
    fencing_token: int
    expires_at_ms: int
    proof_hash: str


class StateChannelAuthorityPolicy:
    def __init__(self, config):
        self.config = config
        try:
            issuers = json.loads(config.state_sse_authority_issuers_json)
        except (TypeError, ValueError) as exc:
            raise AuthorityProofError("State Channel authority issuers must be a JSON object") from exc
        _require(isinstance(issuers, dict) and len(issuers) <= 256, "State Channel authority issuer map exceeds its bound")
        self.issuers = {}
        for realm, keys in issuers.items():
            _require(isinstance(realm, str) and REALM_ID.fullmatch(realm) is not None and realm.startswith("prid:v1:realm:"), "authority realm ID is invalid")
            _require(isinstance(keys, list) and 1 <= len(keys) <= 8, "each authority realm requires bounded explicit issuer keys")
            self.issuers[realm] = frozenset(_key(key) for key in keys)

    def verify(self, proof, route_tag: str, channel_id: str, subject_key_hex: str | None = None,
               *, now_ms: int | None = None) -> VerifiedChannelAuthority:
        _require(isinstance(proof, dict) and set(proof) == {"lease", "binding"}, "authority proof fields are invalid")
        _require(len(canonical_json_bytes(proof)) <= 65536, "authority proof is too large")
        lease, binding = proof["lease"], proof["binding"]
        fields = {"format", "realmId", "branchId", "resourceId", "policy", "holderId", "issuerId", "actions",
                  "fencingToken", "issuedAt", "notBefore", "expiresAt", "renewalOf", "delegationGrantId", "fallback",
                  "signer", "leaseId", "signatureHex"}
        _require(isinstance(lease, dict) and set(lease) == fields and lease["format"] == LEASE_FORMAT, "Realm authority lease format is invalid")
        for name in ("realmId", "branchId", "resourceId", "holderId", "issuerId"):
            _require(isinstance(lease[name], str) and REALM_ID.fullmatch(lease[name]) is not None, "Realm authority identity is invalid")
            _require(REALM_ID.fullmatch(lease[name]).group(1) in REALM_TYPES, "Realm authority identity type is invalid")
        _require(isinstance(lease["policy"], str) and lease["policy"] in AUTHORITY_POLICIES, "Realm authority policy is invalid")
        for name, maximum in (("renewalOf", 96), ("delegationGrantId", 128)):
            _require(lease[name] is None or isinstance(lease[name], str) and 1 <= len(lease[name]) <= maximum, "Realm authority renewal or delegation is invalid")
        fallback = lease["fallback"]
        if fallback is not None:
            _require(isinstance(fallback, dict) and set(fallback) == {"policy", "holderId", "delayMs"}, "Realm authority fallback is invalid")
            _require(isinstance(fallback["policy"], str) and fallback["policy"] in AUTHORITY_POLICIES and _integer(fallback["delayMs"]), "Realm authority fallback is invalid")
            _require(fallback["holderId"] is None or isinstance(fallback["holderId"], str) and REALM_ID.fullmatch(fallback["holderId"]) is not None, "Realm authority fallback holder is invalid")
        _require(lease["realmId"].startswith("prid:v1:realm:") and lease["branchId"].startswith("prid:v1:branch:"), "Realm authority scope is invalid")
        signer = lease["signer"]
        _require(isinstance(signer, dict) and set(signer) == {"publicKeyHex", "fingerprint"}, "authority signer is invalid")
        issuer = _key(signer["publicKeyHex"])
        issuer_hash = hashlib.sha256(issuer).hexdigest()
        _require(signer["fingerprint"] == issuer_hash and issuer in self.issuers.get(lease["realmId"], ()), "authority issuer is not approved for this realm")
        unsigned = {key: value for key, value in lease.items() if key not in {"leaseId", "signatureHex"}}
        encoded = canonical_json_bytes(unsigned)
        expected_id = "sha256:256:" + hashlib.sha256(b"realm-network.authority\x00realm-authority-lease-v1\x00" + encoded).hexdigest()
        _require(lease["leaseId"] == expected_id, "authority lease ID does not match its contents")
        _require(_verify(issuer, b"realm-network.authority.signature\x00realm-authority-lease-v1\x00" + encoded, lease["signatureHex"]), "authority lease signature is invalid")
        _require(all(_integer(lease[name]) for name in ("issuedAt", "notBefore", "expiresAt", "fencingToken")) and lease["fencingToken"] > 0,
                 "authority lease time or fencing token is invalid")
        now = time.time_ns() // 1_000_000 if now_ms is None else now_ms
        _require(lease["issuedAt"] <= lease["notBefore"] <= now < lease["expiresAt"], "authority lease is not active")
        actions = lease["actions"]
        _require(isinstance(actions, list) and 1 <= len(actions) <= 128 and all(isinstance(action, str) and re.fullmatch(r"[a-z][a-z0-9._:-]{0,127}", action) for action in actions), "authority actions are invalid")
        _require(actions == sorted(set(actions)) and "state-channel.publish" in actions, "authority lease does not permit State Channel publication")
        _require(isinstance(binding, dict) and set(binding) == {"payload", "keyId", "signatureHex"}, "authority binding fields are invalid")
        bound = binding["payload"]
        expected = {"format", "networkRootId", "networkRootVersion", "networkRootRollbackVersion", "realmId", "routeTag", "channelId", "leaseId", "holderPublicKeyHex"}
        _require(isinstance(bound, dict) and set(bound) == expected, "authority binding payload is invalid")
        _require(bound["format"] == BINDING_FORMAT and bound["networkRootId"] == self.config.network_root_id
                 and type(bound["networkRootVersion"]) is int and bound["networkRootVersion"] == self.config.network_root_version
                 and type(bound["networkRootRollbackVersion"]) is int and bound["networkRootRollbackVersion"] == self.config.network_root_rollback_version
                 and bound["realmId"] == lease["realmId"] and bound["leaseId"] == lease["leaseId"]
                 and bound["routeTag"] == route_tag and bound["channelId"] == channel_id, "authority binding does not match this network and channel")
        _require(binding["keyId"] == issuer_hash and _verify(issuer, canonical_json_bytes(bound), binding["signatureHex"]), "authority binding was not signed by the approved issuer")
        holder = _key(bound["holderPublicKeyHex"])
        holder_type = REALM_ID.fullmatch(lease["holderId"]).group(1)
        _require(lease["holderId"] == key_controlled_realm_id(holder_type, holder), "authority holder does not control the leased identity")
        if subject_key_hex is not None:
            _require(holder == _key(subject_key_hex), "authority proof belongs to another browser identity")
        return VerifiedChannelAuthority(lease["realmId"], lease["leaseId"], holder, lease["fencingToken"], lease["expiresAt"],
                                        hashlib.sha256(canonical_json_bytes(proof)).hexdigest())


def verify_publication(proof, message: dict, owner_grant: dict, *, now_ms: int | None = None, message_wire: str | None = None) -> str:
    """Require the leased browser key, not a forwarding master's bearer assertion."""
    _require(isinstance(proof, dict) and set(proof) == {"payload", "signatureHex"}, "publication proof fields are invalid")
    payload = proof["payload"]
    expected = {"format", "networkRootId", "routeTag", "channelId", "leaseId", "transportEpoch", "messageHash", "issuedAt", "nonce"}
    _require(isinstance(payload, dict) and set(payload) == expected and payload["format"] == PUBLICATION_FORMAT, "publication proof format is invalid")
    for field in ("networkRootId", "routeTag", "channelId", "leaseId", "transportEpoch"):
        _require(type(payload[field]) is type(owner_grant[field]) and payload[field] == owner_grant[field], "publication proof belongs to a different lease or channel")
    now = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    _require(_integer(payload["issuedAt"]) and abs(now - payload["issuedAt"]) <= 30_000, "publication proof is stale")
    _require(isinstance(payload["nonce"], str) and 16 <= len(payload["nonce"]) <= 128, "publication nonce is invalid")
    raw = message_wire.encode("utf-8") if message_wire is not None else canonical_json_bytes(message)
    _require(payload["messageHash"] == hashlib.sha256(raw).hexdigest(), "publication content was modified")
    _require(_verify(_key(owner_grant["holderPublicKeyHex"]), canonical_json_bytes(payload), proof["signatureHex"]), "publication was not signed by the leased browser authority")
    return hashlib.sha256(canonical_json_bytes(proof)).hexdigest()
