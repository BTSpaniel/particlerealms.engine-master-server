# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Readiness exposes the real issuer fencing delay without making liveness fail."""

from fastapi.testclient import TestClient
import pytest

from app.main import create_app
from app.state_channel_relay_leases import RelayLeaseAuthority, RelayLeaseError, STARTUP_QUIET_SECONDS
from .test_state_channel_relay_leases import lease_fixture


def test_issuer_startup_wait_is_visible_and_expires_on_all_health_surfaces():
    node, _, registry, _, clock, *_ = lease_fixture()
    try:
        app = create_app(node.config)
        federation = app.state.state_channel_federation
        federation.authority = RelayLeaseAuthority(
            registry, node.config, node.trust, monotonic_clock=lambda: clock[0] / 1000,
        )
        # Exercise HTTP routes without starting background producers or a disk registry.
        app.state.node_mesh._has_quorum = True
        client = TestClient(app, raise_server_exceptions=True)
        try:
            response = client.get("/readyz")
            assert response.status_code == 503
            assert response.headers["retry-after"] == str(STARTUP_QUIET_SECONDS)
            assert response.headers["x-particle-readiness-reasons"] == "relay-authority-startup-quarantine"
            assert client.get("/healthz").status_code == 204
            for route in ("/status", "/v3/status"):
                status = client.get(route).json()
                assert status["ready"] is False
                assert status["readinessReasons"] == ["relay-authority-startup-quarantine"]
                assert status["relayStartupRemainingSeconds"] == STARTUP_QUIET_SECONDS
            clock[0] += (STARTUP_QUIET_SECONDS - 1) * 1000 + 1
            assert client.get("/readyz").headers["retry-after"] == "1"
            clock[0] += 999
            response = client.get("/readyz")
            assert response.status_code == 204
            assert "retry-after" not in response.headers
            for route in ("/status", "/v3/status"):
                status = client.get(route).json()
                assert status["ready"] is True
                assert status["readinessReasons"] == []
                assert status["relayStartupRemainingSeconds"] == 0
        finally:
            client.close()
    finally:
        registry.close()


@pytest.mark.parametrize("failed_clock,reason", [
    ("owner", "state-relay-clock-unstable"),
    ("issuer", "relay-authority-clock-unstable"),
])
def test_unstable_relay_clock_stays_unready_after_warmup_without_mutation(failed_clock, reason):
    node, _, registry, _, wall, *_ = lease_fixture()
    monotonic = [wall[0] / 1000]
    try:
        app = create_app(node.config)
        federation = app.state.state_channel_federation
        federation.authority = RelayLeaseAuthority(registry, node.config, node.trust,
            monotonic_clock=lambda: monotonic[0])
        wall[0] += STARTUP_QUIET_SECONDS * 1000
        monotonic[0] += STARTUP_QUIET_SECONDS
        app.state.node_mesh._has_quorum = True
        client = TestClient(app, raise_server_exceptions=True)
        try:
            assert client.get("/readyz").status_code == 204
            # Simulate a wall step beyond the allowed drift, without moving
            # either guard's monotonic anchor or touching a lease record.
            if failed_clock == "issuer":
                wall[0] += (node.config.state_sse_relay_clock_skew_seconds + 1) * 1000
                guard = federation.authority
            else:
                federation._wall_anchor -= (node.config.state_sse_relay_clock_skew_seconds + 1) * 1000
                guard = federation
            with pytest.raises(RelayLeaseError, match=reason):
                guard._now()
            before = tuple(registry.db.iterdump())
            anchors = (guard._wall_anchor, guard._mono_anchor)
            response = client.get("/readyz")
            assert response.status_code == 503
            assert response.headers["x-particle-readiness-reasons"] == reason
            assert "retry-after" not in response.headers
            assert client.get("/healthz").status_code == 204
            for route in ("/status", "/v3/status"):
                status = client.get(route).json()
                assert status["ready"] is False and status["readinessReasons"] == [reason]
                assert status["relayStartupRemainingSeconds"] == 0
            assert tuple(registry.db.iterdump()) == before
            assert (guard._wall_anchor, guard._mono_anchor) == anchors
        finally:
            client.close()
    finally:
        registry.close()
