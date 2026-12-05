# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Shared-registry relay ownership fencing, using only in-memory SQLite."""

import asyncio
from copy import copy
from dataclasses import replace
from types import SimpleNamespace

import pytest

from app.metrics import Metrics
from app.network_registry import NetworkRegistry
from app.state_channel_federation import StateChannelFederation
from app.state_channel_relay_leases import RelayLeaseAuthority, RelayLeaseError, verify_owner_grant, STARTUP_QUIET_SECONDS
from app.state_channels import StateChannelBroker
from .test_state_channel_authority import authority_fixture, owner_request, NOW, ROUTE, CHANNEL
from .test_v3_federation import fleet


def lease_fixture():
    config, proof, holder, key, _ = authority_fixture()
    a, b = fleet(node_mesh_enabled=True, state_sse_relay_authority_node_id="operator-a",
                 state_sse_authority_issuers_json=config.state_sse_authority_issuers_json)
    clock = [NOW - STARTUP_QUIET_SECONDS * 1000]
    registry = NetworkRegistry(":memory:", {}, clock=lambda: clock[0])
    authority = RelayLeaseAuthority(registry, a.config, a.trust, monotonic_clock=lambda: clock[0] / 1000)
    clock[0] = NOW
    return a, b, registry, authority, clock, proof, holder, key


def test_common_issuer_is_idempotent_and_cannot_overlap_writable_owners():
    a, b, registry, authority, clock, proof, holder, key = lease_fixture()
    try:
        request = owner_request(proof, holder, key)
        first = authority.claim(request)
        assert authority.claim(request) == first
        assert verify_owner_grant(first, a, ROUTE, CHANNEL, writable=True, now_ms=clock[0])["transportEpoch"] == 1
        other = owner_request(proof, holder, key, owner="operator-b", nonce="owner-claim-request-0002")
        with pytest.raises(RelayLeaseError, match="still-active"):
            authority.claim(other)
        clock[0] = first["grant"]["payload"]["expiresAt"] + 2000
        other = owner_request(proof, holder, key, owner="operator-b", now=clock[0], nonce="owner-claim-request-0003")
        second = authority.claim(other)
        assert second["grant"]["payload"]["transportEpoch"] == 2
        with pytest.raises(RelayLeaseError):
            verify_owner_grant(first, a, ROUTE, CHANNEL, writable=True, now_ms=clock[0])
        assert verify_owner_grant(second, b, ROUTE, CHANNEL, writable=True, now_ms=clock[0])["ownerNodeId"] == "operator-b"
        with pytest.raises(RelayLeaseError):
            verify_owner_grant(second, a, ROUTE, CHANNEL, writable=True, now_ms=clock[0])
    finally:
        registry.close()


def test_recreated_authority_uses_existing_ownership_rows_and_renewal_keeps_epoch():
    a, _, registry, authority, clock, proof, holder, key = lease_fixture()
    try:
        first = authority.claim(owner_request(proof, holder, key))
        restarted = RelayLeaseAuthority(registry, a.config, a.trust, monotonic_clock=lambda: clock[0] / 1000)
        with pytest.raises(RelayLeaseError, match="startup-quarantine"):
            restarted.claim(owner_request(proof, holder, key, owner="operator-b", nonce="owner-restart-other-0001"))
        assert restarted.claim(owner_request(proof, holder, key)) == first
        clock[0] += STARTUP_QUIET_SECONDS * 1000
        renewed = restarted.claim(owner_request(proof, holder, key, now=clock[0], nonce="owner-renewal-0001"))
        assert renewed["grant"]["payload"]["transportEpoch"] == first["grant"]["payload"]["transportEpoch"]
        assert renewed["grant"]["payload"]["expiresAt"] > first["grant"]["payload"]["expiresAt"]
        assert restarted.lookup(ROUTE, CHANNEL) == renewed
    finally:
        registry.close()


def test_missing_common_authority_and_unapproved_owner_fail_closed():
    a, _, registry, authority, _, proof, holder, key = lease_fixture()
    try:
        with pytest.raises(RelayLeaseError):
            RelayLeaseAuthority(None, a.config, a.trust)
        with pytest.raises(RelayLeaseError, match="not-approved"):
            authority.claim(owner_request(proof, holder, key, owner="outside-operator"))
        assert authority.lookup(ROUTE, CHANNEL) is None
    finally:
        registry.close()


def test_commit_authorization_rechecks_live_membership_on_the_edge():
    a, b, registry, authority, clock, proof, holder, key = lease_fixture()
    session_id = b.hub.create_session(SimpleNamespace())
    b.hub.set_v3_identity(session_id, key.hex(), key.hex())
    b.hub.sessions[session_id]["public_key_raw"] = key
    b.hub.sessions[session_id]["proven"] = True
    b.hub.attach_route(session_id, ROUTE)
    owner = authority.claim(owner_request(proof, holder, key))
    lease = b.trust.issue_state_channel_lease(key.hex(), ROUTE, CHANNEL, "authority", now=clock[0] // 1000)
    federation = StateChannelFederation(b, StateChannelBroker(b.config, Metrics()))
    federation._now = lambda: clock[0]
    body = {"lease": lease, "edgePublicKeyHex": b.trust.public_key_raw.hex(), "ownerGrant": owner}

    async def check():
        assert await federation._rpc(a.config.node_id, "edge.authorize", body) == {"authorized": True}
        b.hub.detach_route(session_id, ROUTE)
        with pytest.raises(RelayLeaseError, match="route-membership-inactive"):
            await federation._rpc(a.config.node_id, "edge.authorize", body)

    try:
        asyncio.run(check())
    finally:
        b.hub.remove_session(session_id)
        registry.close()


def test_replacement_process_cannot_reuse_old_owner_grant_or_overlap_its_lease():
    a, _, registry, authority, clock, proof, holder, key = lease_fixture()
    try:
        first = authority.claim(owner_request(proof, holder, key))
        a.trust.instance_id = "3" * 32
        with pytest.raises(RelayLeaseError, match="not-writable"):
            verify_owner_grant(first, a, ROUTE, CHANNEL, writable=True, now_ms=clock[0])
        with pytest.raises(RelayLeaseError, match="still-active"):
            authority.claim(owner_request(proof, holder, key, owner_instance=a.trust.instance_id, nonce="replacement-process-0001"))
        clock[0] = first["grant"]["payload"]["expiresAt"] + 2000
        replacement = authority.claim(owner_request(proof, holder, key, owner_instance=a.trust.instance_id,
                                                    now=clock[0], nonce="replacement-process-0002"))
        assert verify_owner_grant(replacement, a, ROUTE, CHANNEL, writable=True, now_ms=clock[0])["transportEpoch"] == 2
        a.trust.instance_id = "1" * 32
        with pytest.raises(RelayLeaseError, match="not-writable"):
            verify_owner_grant(replacement, a, ROUTE, CHANNEL, writable=True, now_ms=clock[0])
    finally:
        registry.close()


def test_common_issuer_stops_granting_when_wall_clock_moves_outside_skew_bound():
    a, _, registry, authority, clock, proof, holder, key = lease_fixture()
    try:
        authority._monotonic_clock = lambda: NOW / 1000
        clock[0] += 3000
        with pytest.raises(RelayLeaseError, match="clock-unstable"):
            authority.claim(owner_request(proof, holder, key, now=clock[0]))
        assert registry.db.execute("SELECT count(*) FROM state_channel_relay_leases").fetchone()[0] == 0
    finally:
        registry.close()


def test_even_empty_issuer_waits_monotonic_quiet_period_before_first_grant():
    a, _, registry, _, clock, proof, holder, key = lease_fixture()
    try:
        cold = RelayLeaseAuthority(registry, a.config, a.trust, monotonic_clock=lambda: clock[0] / 1000)
        with pytest.raises(RelayLeaseError, match="startup-quarantine") as rejected:
            cold.claim(owner_request(proof, holder, key))
        assert rejected.value.status == 503 and cold.lookup(ROUTE, CHANNEL) is None
        assert registry.db.execute("SELECT count(*) FROM state_channel_relay_leases").fetchone()[0] == 0
        clock[0] += STARTUP_QUIET_SECONDS * 1000 - 1
        with pytest.raises(RelayLeaseError, match="startup-quarantine"):
            cold.claim(owner_request(proof, holder, key, now=clock[0], nonce="startup-boundary-before-0001"))
        clock[0] += 1
        granted = cold.claim(owner_request(proof, holder, key, now=clock[0], nonce="startup-boundary-ready-0001"))
        assert verify_owner_grant(granted, a, ROUTE, CHANNEL, writable=True, now_ms=clock[0])["transportEpoch"] == 1
    finally:
        registry.close()


@pytest.mark.parametrize("lost_state", [False, True])
def test_restart_clock_jump_and_reduced_limits_cannot_overlap_old_owner(lost_state):
    a, _, registry, _, wall, proof, holder, key = lease_fixture()
    replacement_registry = registry
    try:
        current_config = a.config
        a.config = replace(current_config, state_sse_relay_lease_seconds=120, state_sse_relay_clock_skew_seconds=29)
        monotonic = [0.0]
        wall[0] = NOW - STARTUP_QUIET_SECONDS * 1000
        original = RelayLeaseAuthority(registry, a.config, a.trust, monotonic_clock=lambda: monotonic[0])
        wall[0], monotonic[0] = NOW, float(STARTUP_QUIET_SECONDS)
        old = original.claim(owner_request(proof, holder, key))
        assert verify_owner_grant(old, a, ROUTE, CHANNEL, writable=True, now_ms=NOW)
        # Restart with the same long-term signing key but a new process, a
        # five-minute fast wall clock, and lower lease/skew configuration.
        wall[0] += 300000
        replacement = copy(a)
        replacement.config = current_config
        replacement.trust = copy(a.trust)
        replacement.trust.instance_id = "3" * 32
        if lost_state:
            replacement_registry = NetworkRegistry(":memory:", {}, clock=lambda: wall[0])
        restarted = RelayLeaseAuthority(replacement_registry, current_config, replacement.trust,
                                        monotonic_clock=lambda: monotonic[0])
        with pytest.raises(RelayLeaseError, match="startup-quarantine"):
            restarted.claim(owner_request(proof, holder, key, owner_instance="3" * 32,
                                           now=wall[0], nonce="fast-restarted-owner-0001"))
        # The old process still has a valid grant at its normal clock. The new
        # issuer must not mistake the jumped wall time for elapsed real time.
        assert verify_owner_grant(old, a, ROUTE, CHANNEL, writable=True, now_ms=NOW)
        monotonic[0] += STARTUP_QUIET_SECONDS
        wall[0] += STARTUP_QUIET_SECONDS * 1000
        new = restarted.claim(owner_request(proof, holder, key, owner_instance="3" * 32,
                                            now=wall[0], nonce="quiet-period-complete-0001"))
        assert verify_owner_grant(new, replacement, ROUTE, CHANNEL, writable=True, now_ms=wall[0])
        with pytest.raises(RelayLeaseError, match="expired"):
            verify_owner_grant(old, a, ROUTE, CHANNEL, writable=True, now_ms=NOW + STARTUP_QUIET_SECONDS * 1000)
        assert new["grant"]["payload"]["transportEpoch"] == (1 if lost_state else 2)
    finally:
        if replacement_registry is not registry:
            replacement_registry.close()
        registry.close()
