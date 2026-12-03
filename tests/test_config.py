# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

import math

import pytest

from app.config import V3_ATLAS_ENVELOPE_RESERVE_BYTES, Config, _env_bool, _env_float, _env_int


@pytest.mark.parametrize("overrides", [
    {"outbound_queue_frames": 0},
    {"outbound_queue_bytes": -1},
    {"max_frame_bytes": 0},
    {"max_concurrency": -1},
    {"admission_rate_burst": 0},
    {"admission_rate_per_second": math.nan},
    {"admission_global_burst": 0},
    {"admission_global_per_second": math.inf},
    {"turn_rate_burst": 0},
    {"turn_rate_per_second": math.nan},
    {"turn_global_burst": 0},
    {"turn_global_per_second": math.inf},
    {"max_dedupe_entries": 0},
    {"signal_global_burst": 0},
    {"signal_global_per_second": math.inf},
    {"outbound_send_timeout_seconds": 0},
    {"message_global_burst": 0},
    {"message_global_per_second": math.inf},
    {"route_lease_seconds": math.nan},
    {"proof_deadline_seconds": math.inf},
    {"manifest_ttl_seconds": -1},
    {"v3_max_atlas_records": 0},
    {"v3_max_atlas_records_per_scope": 0},
    {"v3_max_atlas_payload_bytes": 0},
    {"v3_atlas_max_ttl_seconds": 1},
    {"v3_atlas_rate_burst": 0},
    {"v3_atlas_rate_per_second": math.nan},
    {"state_sse_max_connections": 0},
    {"state_sse_max_connections": 64, "state_sse_reserved_connections": 64},
    {"state_sse_max_connections_per_key": 16, "state_sse_max_connections_per_lease": 17},
    {"state_sse_max_connections": 256, "state_sse_reserved_connections": 64,
     "state_sse_max_connections_per_edge": 193},
    {"node_mesh_replica_count": 9},
    {"node_mesh_max_pending_operations": 0},
    {"node_mesh_max_route_descriptors": 127},
    {"route_lease_seconds": 10, "heartbeat_interval_seconds": 20},
    {"network_root_version": 1, "network_root_rollback_version": 2},
    {"signing_key_activates_at": 200, "signing_key_expires_at": 100},
])
def test_unsafe_resource_and_lifecycle_limits_fail_fast(overrides):
    with pytest.raises(ValueError):
        Config(**overrides)


def test_outbound_byte_budget_must_hold_a_maximum_frame():
    with pytest.raises(ValueError, match="at least one maximum-sized frame"):
        Config(max_frame_bytes=65_536, outbound_queue_bytes=32_768)


def test_state_subscriber_defaults_preserve_shared_capacity():
    config = Config()
    shared = config.state_sse_max_connections - config.state_sse_reserved_connections

    assert config.state_sse_max_connections == 256
    assert config.state_sse_reserved_connections == 64
    assert config.state_sse_max_connections_per_lease <= config.state_sse_max_connections_per_key
    assert max(
        config.state_sse_max_connections_per_key,
        config.state_sse_max_connections_per_lease,
        config.state_sse_max_connections_per_route,
        config.state_sse_max_connections_per_edge,
    ) <= shared


@pytest.mark.parametrize("overrides, dependency", [
    ({"v3_atlas_mesh_enabled": True, "v3_atlas_enabled": False, "node_mesh_enabled": True}, "v3_atlas_enabled"),
    ({"v3_atlas_mesh_enabled": True, "v3_atlas_enabled": True, "node_mesh_enabled": False}, "node_mesh_enabled"),
])
def test_atlas_mesh_dependencies_fail_fast(overrides, dependency):
    with pytest.raises(ValueError, match=dependency):
        Config(**overrides)


def test_enabled_atlas_payload_and_signed_envelope_must_fit_frame_budget():
    with pytest.raises(ValueError, match="signed hex envelope"):
        Config(v3_atlas_enabled=True, max_frame_bytes=1024, v3_max_atlas_payload_bytes=256)
    payload_bytes = 16_384
    frame_bytes = payload_bytes * 2 + V3_ATLAS_ENVELOPE_RESERVE_BYTES
    config = Config(
        v3_atlas_enabled=True,
        max_frame_bytes=frame_bytes,
        v3_max_atlas_payload_bytes=payload_bytes,
    )
    assert config.max_frame_bytes == frame_bytes


def test_invalid_environment_values_do_not_silently_fall_back(monkeypatch):
    monkeypatch.setenv("PARTICLE_TEST_INT", "many")
    monkeypatch.setenv("PARTICLE_TEST_FLOAT", "fast")
    monkeypatch.setenv("PARTICLE_TEST_BOOL", "maybe")
    with pytest.raises(ValueError):
        _env_int("PARTICLE_TEST_INT", 1)
    with pytest.raises(ValueError):
        _env_float("PARTICLE_TEST_FLOAT", 1.0)
    with pytest.raises(ValueError):
        _env_bool("PARTICLE_TEST_BOOL", False)
