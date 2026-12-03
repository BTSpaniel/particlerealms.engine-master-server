# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Small deterministic regressions for isolation, atomic writes and replay recovery."""

import asyncio
from copy import deepcopy
from types import SimpleNamespace

import pytest

from app.metrics import Metrics
from app.state_channels import StateChannelBroker, StateChannelPayloadTooLarge, StateChannelSubscriber, _valid_timestamp


ROUTE = "a" * 64
CHANNEL = "test/state"


def broker(**overrides):
    config = dict(
        state_sse_messages_per_channel=8, state_sse_max_channels=8,
        state_sse_max_connections=8, state_sse_channel_idle_seconds=1,
        state_sse_reserved_connections=2, state_sse_max_connections_per_key=6,
        state_sse_max_connections_per_lease=4, state_sse_max_connections_per_route=6,
        state_sse_max_connections_per_edge=6,
        state_sse_heartbeat_seconds=0.001, state_sse_max_retained_bytes=33554432,
        state_sse_max_snapshot_bytes=1048576, state_sse_replay_batch_bytes=262144,
        state_sse_replay_batch_messages=32,
    )
    config.update(overrides)
    return StateChannelBroker(SimpleNamespace(**config), Metrics())


def subscriber(*, route=ROUTE, channel=CHANNEL, role="client", key="key-a", lease="lease-a", edge=None):
    return StateChannelSubscriber(route, channel, role, key, lease, edge)


def projection(sequence=1, data=None, kind="snapshot"):
    return {
        "version": 1, "kind": "projection", "channelId": CHANNEL,
        "id": f"projection-{sequence}", "projectionKind": kind,
        "data": {"value": sequence} if data is None else data,
        "revision": sequence, "sequence": sequence, "authorityId": "authority",
        "authorityEpoch": 1, "causedBy": None, "createdAt": 1,
    }


def test_route_namespace_covers_replay_snapshots_and_authority_presence():
    async def check():
        service = broker()
        other = "b" * 64
        authority = subscriber(role="authority")
        assert await service.enter(authority)
        await service.publish(ROUTE, CHANNEL, projection(), "authority")
        assert await service.has_authority(ROUTE, CHANNEL)
        assert not await service.has_authority(other, CHANNEL)
        assert await service.snapshot(other, CHANNEL) is None
        assert (await service.wait_after(other, CHANNEL, 0, "client", "reader"))["records"] == []
        await service.publish(other, CHANNEL, projection(data={"other": True}), "authority")
        assert (await service.snapshot(ROUTE, CHANNEL))["data"] == {"value": 1}
        await service.leave(authority)
        assert not await service.has_authority(ROUTE, CHANNEL)
    asyncio.run(check())


def test_subscriber_identity_uses_signed_claims_not_signature_encoding():
    claims = {
        "format": "particle-state-channel-lease/1", "issuer": "edge-a", "keyHash": "1" * 64,
        "routeTag": ROUTE, "channelId": CHANNEL, "role": "client", "issuedAt": 1, "expiresAt": 61,
    }
    first = StateChannelSubscriber.from_lease({"payload": claims, "keyId": "a", "signatureHex": "1" * 128})
    equivalent = StateChannelSubscriber.from_lease({"payload": claims, "keyId": "a", "signatureHex": "2" * 128})
    renewed = StateChannelSubscriber.from_lease({
        "payload": {**claims, "issuedAt": 2, "expiresAt": 62}, "keyId": "a", "signatureHex": "3" * 128,
    })

    assert first == equivalent
    assert first.lease_hash != renewed.lease_hash and first.key_hash == renewed.key_hash


def test_lease_and_key_quotas_span_routes_edges_and_release_exactly():
    async def check():
        service = broker(
            state_sse_max_connections=10, state_sse_reserved_connections=2,
            state_sse_max_connections_per_key=3, state_sse_max_connections_per_lease=2,
            state_sse_max_connections_per_route=8, state_sse_max_connections_per_edge=8,
        )
        first = subscriber(key="key-a", lease="lease-a", edge="edge-a")
        renewed = subscriber(route="b" * 64, key="key-a", lease="lease-b", edge="edge-b")
        extra = subscriber(route="c" * 64, key="key-a", lease="lease-c", edge="edge-c")
        unrelated = subscriber(route="d" * 64, key="key-b", lease="lease-d", edge="edge-d")

        assert await service.enter(first)
        assert await service.enter(first)
        assert not await service.enter(first)
        assert await service.enter(renewed)
        assert not await service.enter(extra)
        assert await service.enter(unrelated)
        assert service.connections == 4

        await service.leave(first)
        await service.leave(first)
        await service.leave(first)
        assert service.connections == 2 and "lease-a" not in service._connections_by_lease
        assert await service.enter(extra)

    asyncio.run(check())


def test_route_and_authenticated_edge_quotas_preserve_other_scopes():
    async def check():
        service = broker(
            state_sse_max_connections=10, state_sse_reserved_connections=2,
            state_sse_max_connections_per_key=8, state_sse_max_connections_per_lease=8,
            state_sse_max_connections_per_route=3, state_sse_max_connections_per_edge=4,
        )
        for index in range(3):
            assert await service.enter(subscriber(key=f"key-{index}", lease=f"lease-{index}", edge="edge-a"))
        assert not await service.enter(subscriber(key="key-3", lease="lease-3", edge="edge-b"))
        assert await service.enter(subscriber(route="b" * 64, key="key-4", lease="lease-4", edge="edge-a"))
        assert not await service.enter(subscriber(route="c" * 64, key="key-5", lease="lease-5", edge="edge-a"))
        assert await service.enter(subscriber(route="c" * 64, key="key-5", lease="lease-5", edge="edge-b"))

    asyncio.run(check())


def test_reserved_slots_accept_only_first_streams_for_new_keys():
    async def check():
        service = broker(
            state_sse_max_connections=6, state_sse_reserved_connections=2,
            state_sse_max_connections_per_key=4, state_sse_max_connections_per_lease=4,
            state_sse_max_connections_per_route=4, state_sse_max_connections_per_edge=4,
        )
        admitted = []
        for index in range(4):
            current = subscriber(route=f"{index + 1:064x}", key=f"key-{index}", lease=f"lease-{index}", edge=f"edge-{index}")
            admitted.append(current)
            assert await service.enter(current)
        repeat = subscriber(route="5" * 64, key="key-0", lease="lease-repeat", edge="edge-repeat")
        assert not await service.enter(repeat)
        assert await service.enter(subscriber(route="6" * 64, key="key-4", lease="lease-4", edge="edge-4"))
        assert await service.enter(subscriber(route="7" * 64, key="key-5", lease="lease-5", edge="edge-5"))
        assert not await service.enter(subscriber(route="8" * 64, key="key-6", lease="lease-6", edge="edge-6"))
        await service.leave(admitted[0])
        assert await service.enter(subscriber(route="9" * 64, key="key-6", lease="lease-6", edge="edge-6"))

    asyncio.run(check())


def test_rejected_patch_and_capacity_failure_are_atomic():
    async def check():
        service = broker()
        await service.publish(ROUTE, CHANNEL, projection(), "authority")
        before = deepcopy(service.channels)
        retained = service.retained_bytes
        with pytest.raises(ValueError, match="unsafe"):
            await service.publish(ROUTE, CHANNEL, projection(2, {"constructor": 1}, "merge-patch"), "authority")
        assert service.channels == before and service.retained_bytes == retained
        service.config.state_sse_max_retained_bytes = retained
        with pytest.raises(OverflowError):
            await service.publish(ROUTE, CHANNEL, projection(2), "authority")
        assert service.channels == before and service.retained_bytes == retained
        assert service.metrics.gauge_value("state_sse_retained_bytes") == retained
        with pytest.raises(OverflowError):
            await service.publish("b" * 64, CHANNEL, projection(), "authority")
        assert service.channels == before and service.retained_bytes == retained
    asyncio.run(check())


def test_cumulative_snapshot_limit_rejects_small_patches_before_mutation():
    async def check():
        service = broker()
        await service.publish(ROUTE, CHANNEL, projection(data={"first": "x" * 1024}), "authority")
        before = deepcopy(service.channels)
        size = service.channels[(ROUTE, CHANNEL)]["snapshotBytes"]
        service.config.state_sse_max_snapshot_bytes = size + 512
        with pytest.raises(StateChannelPayloadTooLarge):
            await service.publish(ROUTE, CHANNEL, projection(2, {"second": "y" * 1024}, "merge-patch"), "authority")
        assert service.channels == before
        assert service.retained_bytes == sum(state["retainedBytes"] for state in service.channels.values())
    asyncio.run(check())


def test_ring_replacement_and_idle_pruning_release_exact_accounting():
    async def check():
        service = broker(state_sse_messages_per_channel=2)
        for sequence in range(1, 12):
            await service.publish(ROUTE, CHANNEL, projection(sequence), "authority")
            assert service.retained_bytes == sum(state["retainedBytes"] for state in service.channels.values())
        state = service.channels[(ROUTE, CHANNEL)]
        previous_generation = state["generation"]
        assert len(state["records"]) == 2
        state["lastActivity"] -= 10
        assert await service.prune() == 1
        assert service.retained_bytes == 0
        assert service.metrics.gauge_value("state_sse_retained_bytes") == 0
        await service.publish(ROUTE, CHANNEL, projection(), "authority")
        assert service.channels[(ROUTE, CHANNEL)]["generation"] != previous_generation
    asyncio.run(check())


def test_replay_batches_preserve_order_and_do_not_share_mutable_state():
    async def check():
        service = broker(state_sse_replay_batch_messages=2)
        for sequence in range(1, 6):
            await service.publish(ROUTE, CHANNEL, projection(sequence), "authority")
        first = await service.wait_after(ROUTE, CHANNEL, 0, "client", "reader", initial=True)
        assert first["control"]["kind"] == "ready"
        assert [item["id"] for item in first["records"]] == [1, 2]
        second = await service.wait_after(ROUTE, CHANNEL, first["cursor"], "client", "reader", first["generation"])
        assert [item["id"] for item in second["records"]] == [3, 4]
        first["records"][0]["message"]["data"]["value"] = "changed"
        repeated = await service.wait_after(ROUTE, CHANNEL, 0, "client", "reader", first["generation"])
        assert repeated["records"][0]["message"]["data"]["value"] == 1
        service.config.state_sse_replay_batch_bytes = 1
        large = await service.wait_after(ROUTE, CHANNEL, 0, "client", "reader")
        assert len(large["records"]) == 1
        filtered = await service.wait_after(ROUTE, CHANNEL, 0, "authority", "reader")
        assert filtered["records"] == [] and filtered["cursor"] == 5
    asyncio.run(check())


def test_restart_ahead_cursor_and_replay_gap_report_explicit_resets():
    async def check():
        original = broker()
        await original.publish(ROUTE, CHANNEL, projection(), "authority")
        old_generation = original.channels[(ROUTE, CHANNEL)]["generation"]
        replacement = broker(state_sse_messages_per_channel=2)
        await replacement.publish(ROUTE, CHANNEL, projection(), "authority")
        restarted = await replacement.wait_after(ROUTE, CHANNEL, 100, "client", "reader", old_generation, initial=True)
        assert restarted["control"]["reason"] == "generation-changed"
        assert [record["id"] for record in restarted["records"]] == [1]
        current = restarted["generation"]
        ahead = await replacement.wait_after(ROUTE, CHANNEL, 100, "client", "reader", current)
        assert ahead["control"]["reason"] == "cursor-ahead"
        for sequence in range(2, 6):
            await replacement.publish(ROUTE, CHANNEL, projection(sequence), "authority")
        gap = await replacement.wait_after(ROUTE, CHANNEL, 1, "client", "reader", current)
        assert gap["control"]["reason"] == "replay-gap"
        assert [record["id"] for record in gap["records"]] == [4, 5]
        legacy = await replacement.wait_after(ROUTE, CHANNEL, 100, "client", "reader", initial=True)
        assert [record["id"] for record in legacy["records"]] == [4, 5]
    asyncio.run(check())


def test_null_snapshot_replaces_previous_state_and_extreme_timestamp_is_invalid():
    async def check():
        service = broker()
        await service.publish(ROUTE, CHANNEL, projection(), "authority")
        message = projection(2)
        message["data"] = None
        await service.publish(ROUTE, CHANNEL, message, "authority")
        assert (await service.snapshot(ROUTE, CHANNEL))["data"] is None
    asyncio.run(check())
    assert not _valid_timestamp(10 ** 1000)


def test_escaped_snapshot_wire_size_is_bounded_and_malformed_kinds_are_invalid():
    async def check():
        service = broker(state_sse_max_snapshot_bytes=50000)
        await service.publish(ROUTE, CHANNEL, projection(), "authority")
        with pytest.raises(StateChannelPayloadTooLarge):
            await service.publish(ROUTE, CHANNEL, projection(2, {"control": "\u0000" * 10000}), "authority")
        assert (await service.snapshot(ROUTE, CHANNEL))["data"] == {"value": 1}
    asyncio.run(check())
    from app.state_channels import _valid_message
    assert not _valid_message({**projection(), "kind": []}, CHANNEL, {"projection"})
    assert not _valid_message({**projection(), "projectionKind": {}}, CHANNEL, {"projection"})
