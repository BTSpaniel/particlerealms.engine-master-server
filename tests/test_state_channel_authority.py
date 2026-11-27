# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Issuer binding and original-browser signatures use existing Realm lease bytes."""

from copy import deepcopy
import hashlib
import json
from types import SimpleNamespace

import pytest

from app.canonical import canonical_json_bytes
from app.state_channel_authority import (
    AuthorityProofError, StateChannelAuthorityPolicy, key_controlled_realm_id, verify_publication,
)
from .test_v3 import _identity, _sign


NOW = 1800000000000
ROUTE = "d" * 64
CHANNEL = "realm/protected"
REALM = "prid:v1:realm:" + "1" * 64


def authority_fixture(*, root="particle-network-root-v1", now=NOW, fencing=1):
    issuer, issuer_key = _identity()
    holder, holder_key = _identity()
    lease = {
        "format": "realm-authority-lease-v1", "realmId": REALM,
        "branchId": "prid:v1:branch:" + "2" * 64, "resourceId": "prid:v1:object:" + "3" * 64,
        "policy": "host", "holderId": key_controlled_realm_id("device", holder_key),
        "issuerId": key_controlled_realm_id("user", issuer_key), "actions": ["state-channel.publish"],
        "fencingToken": fencing, "issuedAt": now - 1000, "notBefore": now - 1000, "expiresAt": now + 3600000,
        "renewalOf": None, "delegationGrantId": None, "fallback": None,
        "signer": {"publicKeyHex": issuer_key.hex(), "fingerprint": hashlib.sha256(issuer_key).hexdigest()},
    }
    encoded = canonical_json_bytes(lease)
    lease["leaseId"] = "sha256:256:" + hashlib.sha256(b"realm-network.authority\x00realm-authority-lease-v1\x00" + encoded).hexdigest()
    lease["signatureHex"] = _sign(issuer, b"realm-network.authority.signature\x00realm-authority-lease-v1\x00" + encoded)
    binding = {
        "format": "particle-state-channel-authority-binding/1", "networkRootId": root,
        "networkRootVersion": 1, "networkRootRollbackVersion": 0, "realmId": REALM,
        "routeTag": ROUTE, "channelId": CHANNEL, "leaseId": lease["leaseId"], "holderPublicKeyHex": holder_key.hex(),
    }
    proof = {"lease": lease, "binding": {"payload": binding, "keyId": hashlib.sha256(issuer_key).hexdigest(),
                                         "signatureHex": _sign(issuer, canonical_json_bytes(binding))}}
    config = SimpleNamespace(network_root_id=root, network_root_version=1, network_root_rollback_version=0,
                             state_sse_authority_issuers_json=json.dumps({REALM: [issuer_key.hex()]}))
    return config, proof, holder, holder_key, issuer


def owner_request(proof, holder, holder_key, *, owner="operator-a", owner_instance=None, now=NOW, nonce="owner-claim-request-0001"):
    request = {
        "format": "particle-state-channel-lease-request/1", "publicKeyHex": holder_key.hex(),
        "routeTag": ROUTE, "channelId": CHANNEL, "role": "authority", "nonce": nonce,
        "issuedAt": now // 1000, "ownerNodeId": owner,
        "ownerInstanceId": owner_instance or ("1" if owner == "operator-a" else "2") * 32,
        "authorityProofHash": hashlib.sha256(canonical_json_bytes(proof)).hexdigest(),
    }
    return {"authorityProof": proof, "request": request, "signatureHex": _sign(holder, canonical_json_bytes(request))}


def test_existing_realm_lease_and_issuer_signed_binding_authorize_only_the_holder():
    config, proof, _, key, _ = authority_fixture()
    policy = StateChannelAuthorityPolicy(config)
    verified = policy.verify(proof, ROUTE, CHANNEL, key.hex(), now_ms=NOW)
    assert verified.holder_key == key and verified.fencing_token == 1
    assert verified.realm_id == REALM
    with pytest.raises(AuthorityProofError):
        policy.verify(proof, "e" * 64, CHANNEL, now_ms=NOW)
    with pytest.raises(AuthorityProofError):
        policy.verify(proof, ROUTE, "another/channel", now_ms=NOW)
    with pytest.raises(AuthorityProofError):
        policy.verify(proof, ROUTE, CHANNEL, _identity()[1].hex(), now_ms=NOW)
    with pytest.raises(AuthorityProofError):
        policy.verify(proof, ROUTE, CHANNEL, now_ms=NOW + 3600000)


def test_empty_issuer_policy_and_self_signed_or_cross_network_substitutions_fail_closed():
    config, proof, _, _, issuer = authority_fixture()
    empty = SimpleNamespace(**{**vars(config), "state_sse_authority_issuers_json": "{}"})
    with pytest.raises(AuthorityProofError):
        StateChannelAuthorityPolicy(empty).verify(proof, ROUTE, CHANNEL, now_ms=NOW)
    wrong = deepcopy(proof)
    wrong["binding"]["payload"]["networkRootId"] = "independent-root"
    wrong["binding"]["signatureHex"] = _sign(issuer, canonical_json_bytes(wrong["binding"]["payload"]))
    with pytest.raises(AuthorityProofError):
        StateChannelAuthorityPolicy(config).verify(wrong, ROUTE, CHANNEL, now_ms=NOW)
    wrong = deepcopy(proof)
    wrong["binding"]["payload"]["holderPublicKeyHex"] = _identity()[1].hex()
    wrong["binding"]["signatureHex"] = _sign(issuer, canonical_json_bytes(wrong["binding"]["payload"]))
    with pytest.raises(AuthorityProofError):
        StateChannelAuthorityPolicy(config).verify(wrong, ROUTE, CHANNEL, now_ms=NOW)


def test_forwarding_operator_cannot_modify_or_sign_an_authority_publication():
    config, proof, holder, key, _ = authority_fixture()
    message = {"version": 1, "kind": "projection", "channelId": CHANNEL, "data": {"private": "original"}}
    grant = {"networkRootId": config.network_root_id, "routeTag": ROUTE, "channelId": CHANNEL,
             "leaseId": proof["lease"]["leaseId"], "holderPublicKeyHex": key.hex(), "transportEpoch": 1}
    payload = {"format": "particle-state-channel-publication/1", **{name: grant[name] for name in ("networkRootId", "routeTag", "channelId", "leaseId", "transportEpoch")},
               "messageHash": hashlib.sha256(canonical_json_bytes(message)).hexdigest(), "issuedAt": NOW,
               "nonce": "publication-proof-0001"}
    publication = {"payload": payload, "signatureHex": _sign(holder, canonical_json_bytes(payload))}
    assert len(verify_publication(publication, message, grant, now_ms=NOW)) == 64
    with pytest.raises(AuthorityProofError):
        verify_publication(publication, {**message, "data": {"private": "changed"}}, grant, now_ms=NOW)
    forged = {**publication, "signatureHex": _sign(_identity()[0], canonical_json_bytes(payload))}
    with pytest.raises(AuthorityProofError):
        verify_publication(forged, message, grant, now_ms=NOW)
    with pytest.raises(AuthorityProofError):
        verify_publication(publication, message, {**grant, "transportEpoch": 2}, now_ms=NOW)
    with pytest.raises(AuthorityProofError):
        verify_publication(publication, message, grant, now_ms=NOW + 30001)
