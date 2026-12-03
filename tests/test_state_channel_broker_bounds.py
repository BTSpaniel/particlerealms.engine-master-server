# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Small deterministic regressions for isolation, atomic writes and replay recovery."""

import asyncio
from copy import deepcopy
from types import SimpleNamespace

import pytest

from app.metrics import Metrics
from app.state_channels import StateChannelBroker, StateChannelPayloadTooLarge, _valid_timestamp


ROUTE = "a" * 64
CHANNEL = "test/state"


def broker(**overrides):
    config = dict(
        state_sse_messages_per_channel=8, state_sse_max_channels=8,
        state_sse_max_connections=8, state_sse_channel_idle_seconds=1,
        state_sse_heartbeat_seconds=0.001, state_sse_max_retained_bytes=33554432,
        state_sse_max_snapshot_bytes=1048576, state_sse_replay_batch_bytes=262144,
        state_sse_replay_batch_messages=32,
    )
    config.update(overrides)
    return StateChannelBroker(SimpleNamespace(**config), Metrics())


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
        assert await service.enter(ROUTE, CHANNEL, "authority")
        await service.publish(ROUTE, CHANNEL, projection(), "authority")
        assert await service.has_authority(ROUTE, CHANNEL)
        assert not await service.has_authority(other, CHANNEL)
        assert await service.snapshot(other, CHANNEL) is None
        assert (await service.wait_after(other, CHANNEL, 0, "client", "reader"))["records"] == []
        await service.publish(other, CHANNEL, projection(data={"other": True}), "authority")
        assert (await service.snapshot(ROUTE, CHANNEL))["data"] == {"value": 1}
        await service.leave(ROUTE, CHANNEL, "authority")
        assert not await service.has_authority(ROUTE, CHANNEL)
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


def test_receipts_remain_targeted_to_the_bound_client_identity():
    async def check():
        service = broker()
        for sequence, client_id in enumerate(("client-a", "client-b"), 1):
            await service.publish(ROUTE, CHANNEL, {
                "version": 1, "kind": "receipt", "channelId": CHANNEL,
                "id": f"receipt-{sequence}", "intentId": f"intent-{sequence}",
                "clientId": client_id, "status": "accepted", "reason": None,
                "revision": sequence, "sequence": sequence, "authorityEpoch": 1, "createdAt": 1,
            }, "authority")
        client_a = await service.wait_after(ROUTE, CHANNEL, 0, "client", "client-a")
        client_b = await service.wait_after(ROUTE, CHANNEL, 0, "client", "client-b")
        assert [record["message"]["clientId"] for record in client_a["records"]] == ["client-a"]
        assert [record["message"]["clientId"] for record in client_b["records"]] == ["client-b"]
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
