# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Real signature/policy regressions; all data and SQLite fixtures stay in RAM."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
import hashlib
import sys
import threading
from unittest.mock import patch

import pytest

from app.canonical import canonical_json_bytes
from app.config import Config
from app.session_crypto import verify_signature
from app.state_channel_relay_leases import RelayLeaseError, verify_owner_grant
from app.trust import NodeTrust
from app.verified_signature_cache import MAX_ENTRIES, MAX_OBSERVATIONS, MAX_RETAINED_BYTES, VerifiedSignatureCache
from .test_state_channel_authority import CHANNEL, ROUTE, owner_request
from .test_state_channel_relay_leases import lease_fixture


def signed_bytes(trust, value):
    signed = trust.sign_object({"value": value})
    return canonical_json_bytes(signed["payload"]), bytes.fromhex(signed["signatureHex"])


def test_signed_object_cache_hits_still_canonicalize_mutable_payload_and_reject_tampering():
    trust = NodeTrust(Config())
    signed = trust.sign_object({"nested": {"value": 1}})
    other = NodeTrust(Config())
    with patch("app.trust.verify_signature", wraps=verify_signature) as verified:
        assert trust.verify_signed_object(signed)
        assert trust.verify_signed_object(deepcopy(signed))
        assert verified.call_count == 1
        signed["payload"]["nested"]["value"] = 2
        assert not trust.verify_signed_object(signed)
        signed["payload"]["nested"]["value"] = 1
        assert trust.verify_signed_object(signed)
        assert verified.call_count == 2
        altered = deepcopy(signed)
        altered["signatureHex"] = "00" * 64
        assert not trust.verify_signed_object(altered)
        assert not trust.verify_signed_object(altered)
        assert verified.call_count == 4  # Invalid signatures never enter the cache.
        assert not trust.verify_signed_object(signed, other.public_key_raw)
        assert verified.call_count == 4  # Current keyId check precedes cache lookup.
        altered = deepcopy(signed)
        altered["keyId"] = other.key_id
        assert not trust.verify_signed_object(altered, other.public_key_raw)
        assert verified.call_count == 5
        altered = {**signed, "extra": True}
        assert not trust.verify_signed_object(altered)
        assert verified.call_count == 5
    assert trust._verified_signatures.info()["entries"] == 1


def test_cached_signature_never_caches_state_lease_expiry_role_or_route_policy():
    trust = NodeTrust(Config())
    lease = trust.issue_state_channel_lease(trust.public_key_raw.hex(), ROUTE, CHANNEL, "client")
    claims = lease["payload"]
    assert claims["format"] == "particle-state-channel-lease/2"
    assert claims["keyHash"] == hashlib.sha256(trust.public_key_raw).hexdigest()
    assert claims["clientId"] == "client:" + claims["keyHash"]
    unbound = trust.sign_object({**claims, "clientId": "victim-client"})
    assert not trust.verify_state_channel_lease(unbound, channel_id=CHANNEL, now=claims["issuedAt"])
    issued, expires = lease["payload"]["issuedAt"], lease["payload"]["expiresAt"]
    with patch("app.trust.verify_signature", wraps=verify_signature) as verified:
        assert trust.verify_state_channel_lease(lease, channel_id=CHANNEL, now=issued)
        assert not trust.verify_state_channel_lease(lease, channel_id=CHANNEL, now=expires + 1)
        assert not trust.verify_state_channel_lease(lease, required_role="authority", now=issued)
        assert not trust.verify_state_channel_lease(lease, route_tag="e" * 64, now=issued)
        trust.config = replace(trust.config, state_sse_enabled=False)
        assert not trust.verify_state_channel_lease(lease, now=issued)
        assert verified.call_count == 1


def test_cached_owner_math_still_checks_pins_membership_revocation_and_expiry():
    a, b, registry, authority, clock, proof, holder, key = lease_fixture()
    try:
        owner = authority.claim(owner_request(proof, holder, key))
        trusted = b.trusted[a.config.node_id]
        context = b.v3.config
        with patch("app.trust.verify_signature", wraps=verify_signature) as verified:
            assert verify_owner_grant(owner, b, ROUTE, CHANNEL, now_ms=clock[0])
            assert verify_owner_grant(owner, b, ROUTE, CHANNEL, now_ms=clock[0])
            baseline = verified.call_count
            b.trusted[a.config.node_id] = replace(trusted, server_key_pin="0" * 64)
            with pytest.raises(RelayLeaseError):
                verify_owner_grant(owner, b, ROUTE, CHANNEL, now_ms=clock[0])
            b.trusted[a.config.node_id] = trusted
            b.v3.config = replace(context, node_mesh_membership_epoch=context.node_mesh_membership_epoch + 1)
            with pytest.raises(RelayLeaseError):
                verify_owner_grant(owner, b, ROUTE, CHANNEL, now_ms=clock[0])
            b.v3.config = context
            with pytest.raises(RelayLeaseError):
                verify_owner_grant(owner, b, ROUTE, CHANNEL, now_ms=owner["grant"]["payload"]["expiresAt"])
            b.trusted.pop(a.config.node_id)
            with pytest.raises(RelayLeaseError):
                verify_owner_grant(owner, b, ROUTE, CHANNEL, now_ms=clock[0])
            assert verified.call_count == baseline
        assert b.trust._verified_signatures.info()["entries"] == 1
    finally:
        registry.close()


def test_cached_owner_math_does_not_accept_a_replacement_owner_instance():
    a, _, registry, authority, clock, proof, holder, key = lease_fixture()
    try:
        owner = authority.claim(owner_request(proof, holder, key))
        with patch("app.trust.verify_signature", wraps=verify_signature) as verified:
            assert verify_owner_grant(owner, a, ROUTE, CHANNEL, writable=True, now_ms=clock[0])
            baseline = verified.call_count
            a.trust.instance_id = "e" * 32
            with pytest.raises(RelayLeaseError):
                verify_owner_grant(owner, a, ROUTE, CHANNEL, writable=True, now_ms=clock[0])
            assert verified.call_count == baseline
    finally:
        registry.close()


def test_concurrent_misses_verify_outside_lock_and_charge_one_success():
    trust, cache = NodeTrust(Config()), VerifiedSignatureCache()
    message, signature = signed_bytes(trust, "concurrent")
    barrier, calls = threading.Barrier(4), []
    def verify(key, raw, signed):
        calls.append(threading.get_ident())
        barrier.wait(timeout=3)
        return verify_signature(key, raw, signed)
    with ThreadPoolExecutor(max_workers=4) as workers:
        futures = [workers.submit(cache.verify, trust.public_key_raw, message, signature, verify) for _ in range(4)]
        assert all(future.result(timeout=5) for future in futures)
    assert len(calls) == 4
    assert cache.metrics()["counters"] == {
        "signature_cache_hits": 0, "signature_cache_misses": 4, "signature_cache_evictions": 0,
    }
    assert cache.info()["entries"] == 1
    before = cache.info()
    assert cache.verify(trust.public_key_raw, message, signature, lambda *_: pytest.fail("cached proof reverified"))
    assert cache.metrics()["counters"]["signature_cache_hits"] == 1
    assert cache.info() == before


def test_lru_eviction_and_invalid_churn_preserve_bounds():
    trust, cache = NodeTrust(Config()), VerifiedSignatureCache(max_entries=2, max_bytes=8192)
    values = [signed_bytes(trust, value) for value in ("a", "b", "c")]
    calls = []
    def verified(key, message, signature):
        calls.append(message)
        return verify_signature(key, message, signature)
    for index in (0, 1, 0, 2, 1):
        assert cache.verify(trust.public_key_raw, *values[index], verified)
    assert calls == [values[index][0] for index in (0, 1, 2, 1)]
    assert cache.metrics()["counters"] == {
        "signature_cache_hits": 1, "signature_cache_misses": 4, "signature_cache_evictions": 2,
    }
    assert cache.info()["entries"] == 2
    before = cache.info()
    for i in range(128):
        assert not cache.verify(trust.public_key_raw, str(i).encode(), b"\0" * 64, verified)
    assert cache.info() == before


def test_retained_byte_limit_includes_real_mapping_and_key_objects_after_every_insert():
    trust, cache = NodeTrust(Config()), VerifiedSignatureCache(max_bytes=4096)
    for index in range(160):
        assert cache.verify(trust.public_key_raw, *signed_bytes(trust, index), verify_signature)
        actual = sys.getsizeof(cache._entries) + sys.getsizeof(cache)
        actual += sum(sys.getsizeof(key) + sum(sys.getsizeof(item) for item in key) + sys.getsizeof(charge)
                      for key, charge in cache._entries.items())
        info = cache.info()
        assert actual <= info["retainedBytes"] <= 4096
        assert info["entries"] <= MAX_ENTRIES
    assert 0 < cache.info()["entries"] < 160


def test_cache_activity_saturates_without_changing_verification_or_retention():
    trust = NodeTrust(Config())
    cache = VerifiedSignatureCache(max_entries=1, max_bytes=8192)
    for name in ("_hits", "_misses", "_evictions"):
        setattr(cache, name, MAX_OBSERVATIONS - 1)
    for payload in ("a", "b", "c"):
        message, signature = signed_bytes(trust, payload)
        for _ in range(2):
            assert cache.verify(trust.public_key_raw, message, signature, verify_signature)
    observed = cache.metrics()
    assert set(observed["counters"].values()) == {MAX_OBSERVATIONS}
    assert observed["gauges"]["signature_cache_entries"] == 1
    assert observed["gauges"]["signature_cache_retained_bytes"] == cache.info()["retainedBytes"]


def test_mutable_inputs_use_original_verifier_without_retaining_buffers():
    trust, cache = NodeTrust(Config()), VerifiedSignatureCache()
    message, signature = signed_bytes(trust, "mutable-signature")
    mutable = bytearray(signature)
    assert cache.verify(trust.public_key_raw, message, mutable, verify_signature) == verify_signature(
        trust.public_key_raw, message, mutable)
    assert cache.info()["entries"] == 0
    mutable[:] = b"\0" * 64
    assert not cache.verify(trust.public_key_raw, message, mutable, verify_signature)
    assert cache.info()["entries"] == 0


@pytest.mark.parametrize("limits", [
    {"max_entries": 0}, {"max_entries": True}, {"max_entries": MAX_ENTRIES + 1},
    {"max_bytes": 256}, {"max_bytes": MAX_RETAINED_BYTES + 1}, {"max_bytes": 1.0},
])
def test_limits_cannot_exceed_fixed_caps_or_omit_empty_bookkeeping(limits):
    with pytest.raises(ValueError):
        VerifiedSignatureCache(**limits)


def test_verifier_failure_is_not_cached():
    trust, cache = NodeTrust(Config()), VerifiedSignatureCache()
    message, signature = signed_bytes(trust, "failure")
    def unavailable(*_):
        raise RuntimeError("injected verifier failure")
    with pytest.raises(RuntimeError):
        cache.verify(trust.public_key_raw, message, signature, unavailable)
    assert cache.info()["entries"] == 0
    assert cache.verify(trust.public_key_raw, message, signature, verify_signature)
