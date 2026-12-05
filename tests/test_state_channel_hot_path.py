# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""In-memory hot-path regressions with semantic and retained-size assertions."""
import asyncio
from collections import deque
from copy import deepcopy
import sys
import json

import pytest

from app import state_channels as channels
from tests.test_state_channel_broker_bounds import CHANNEL, ROUTE, broker, projection


class CountedDeque(deque):
    def __init__(self, source):
        super().__init__(source, maxlen=source.maxlen)
        self.visited = 0

    def __iter__(self):
        for value in super().__iter__():
            self.visited += 1
            yield value


def nonprojection(kind):
    message = {"version": 1, "kind": kind, "channelId": CHANNEL, "id": kind + "-1",
               "clientId": "reader", "authorityEpoch": 1, "createdAt": 1}
    if kind == "intent":
        message.update(action="move", payload={"delta": 1}, expectedRevision=1)
    else:
        message.update(intentId="intent-1", status="accepted", reason=None, revision=1, sequence=1)
    assert channels._valid_message(message, CHANNEL, {kind})
    return message


def assert_accounting(service):
    assert service.retained_bytes == sum(value["retainedBytes"] for value in service.channels.values())
    assert service.metrics.gauge_value("state_sse_retained_bytes") == service.retained_bytes


def test_compact_retention_preserves_exact_messages_and_isolates_all_returned_objects():
    async def check():
        service = broker()
        message = projection(1, {"nested": [{"text": "snowman \u2603", "values": [None, True, 1, 1.5]}]})
        expected = deepcopy(message)
        result = await service.publish(ROUTE, CHANNEL, message, "authority")
        stored, charged = service.channels[(ROUTE, CHANNEL)]["records"][0]
        assert isinstance(stored["payload"], bytes) and json.loads(stored["payload"]) == expected
        old_record = {"id": 1, "event": "projection", "message": expected, "sender": "authority"}
        assert channels._retained_size(stored) < channels._retained_size(old_record)
        assert charged >= channels._retained_size(stored)
        message["data"]["nested"].clear()
        result["message"]["data"]["nested"].clear()
        for _ in range(2):
            replay = await service.wait_after(ROUTE, CHANNEL, 0, "client", "reader")
            assert replay["records"][0]["message"] == expected
            replay["records"][0]["message"]["data"]["nested"].clear()
        assert (await service.snapshot(ROUTE, CHANNEL))["data"] == expected["data"]
        assert_accounting(service)
    asyncio.run(check())


def assert_snapshot_cache(state):
    snapshot = state["snapshot"]
    assert state["snapshotBytes"] == (channels._retained_size(snapshot) if snapshot is not None else 0)
    assert state["snapshotWireBytes"] == (len(channels.canonical_json_bytes(snapshot)) if snapshot is not None else 0)


@pytest.mark.parametrize("initial", [False, True])
def test_caught_up_batch_does_not_walk_retained_records_and_preserves_initial_control(initial):
    async def check():
        service = broker()
        for index in range(1, 5):
            await service.publish(ROUTE, CHANNEL, projection(index), "authority")
        state = service.channels[(ROUTE, CHANNEL)]
        state["records"] = CountedDeque(state["records"])
        before = service.retained_bytes
        batch = service._batch(state, 4, "client", "reader", state["generation"], initial)
        control = ({"format": channels.STATE_CHANNEL_CONTROL_FORMAT, "kind": "ready",
                    "generation": state["generation"], "reason": "initial"} if initial else None)
        assert batch == {"records": [], "cursor": 4, "generation": state["generation"], "control": control}
        assert state["records"].visited == 0
        assert service.retained_bytes == before
    asyncio.run(check())


@pytest.mark.parametrize("reason", ["generation-changed", "cursor-ahead", "replay-gap"])
def test_reset_processing_precedes_caught_up_fast_path_and_preserves_replay(reason):
    async def check():
        service = broker(state_sse_messages_per_channel=2)
        for index in range(1, 6):
            await service.publish(ROUTE, CHANNEL, projection(index), "authority")
        state = service.channels[(ROUTE, CHANNEL)]
        state["records"] = CountedDeque(state["records"])
        after = 5 if reason == "generation-changed" else (9 if reason == "cursor-ahead" else 1)
        generation = "0" * 32 if reason == "generation-changed" else state["generation"]
        batch = service._batch(state, after, "client", "reader", generation, False)
        assert batch["control"] == {"format": channels.STATE_CHANNEL_CONTROL_FORMAT, "kind": "reset",
                                    "generation": state["generation"], "reason": reason}
        assert [record["id"] for record in batch["records"]] == [4, 5]
        assert batch["cursor"] == 5 and state["records"].visited == 2
    asyncio.run(check())


def test_intents_and_receipts_reuse_owned_snapshot_measurements(monkeypatch):
    async def check():
        service = broker()
        original = projection(data={"payload": "x" * 2048})
        await service.publish(ROUTE, CHANNEL, original, "authority")
        state = service.channels[(ROUTE, CHANNEL)]
        owned = state["snapshot"]
        original["data"]["payload"] = "caller changed input"
        returned = await service.snapshot(ROUTE, CHANNEL)
        returned["data"]["payload"] = "caller changed returned snapshot"
        retained, wire = channels._retained_size, channels.canonical_json_bytes
        def no_snapshot_walk(value):
            assert value is not owned, "unchanged snapshot was remeasured"
            return retained(value)
        def no_snapshot_serialization(value):
            assert value is not owned, "unchanged snapshot was serialized again"
            return wire(value)
        with monkeypatch.context() as patch:
            patch.setattr(channels, "_retained_size", no_snapshot_walk)
            patch.setattr(channels, "canonical_json_bytes", no_snapshot_serialization)
            await service.publish(ROUTE, CHANNEL, nonprojection("intent"), "reader")
            await service.publish(ROUTE, CHANNEL, nonprojection("receipt"), "authority")
        assert state["snapshot"] is owned and owned["data"]["payload"] == "x" * 2048
        assert state["sequence"] == 3
        assert_snapshot_cache(state)
        assert_accounting(service)
    asyncio.run(check())


def test_patch_event_and_null_snapshot_replacements_refresh_both_cached_sizes():
    async def check():
        service = broker()
        await service.publish(ROUTE, CHANNEL, projection(data={"initial": "one"}), "authority")
        state = service.channels[(ROUTE, CHANNEL)]
        previous = state["snapshot"]
        await service.publish(ROUTE, CHANNEL, projection(2, {"second": "y" * 1024}, "merge-patch"), "authority")
        assert state["snapshot"] is not previous and state["snapshot"]["data"]["initial"] == "one"
        assert_snapshot_cache(state)
        previous = state["snapshot"]
        event = projection(3, {"notSnapshotData": True}, "event")
        event["id"] = "event-with-longer-projection-metadata"
        await service.publish(ROUTE, CHANNEL, event, "authority")
        assert state["snapshot"] is not previous and state["snapshot"]["data"] == previous["data"]
        assert state["snapshot"]["id"] == event["id"]
        assert_snapshot_cache(state)
        await service.publish(ROUTE, CHANNEL, {**projection(4), "data": None}, "authority")
        assert state["snapshot"]["data"] is None
        assert_snapshot_cache(state)
        assert_accounting(service)
    asyncio.run(check())


def test_event_before_snapshot_keeps_zero_cache():
    async def check():
        service = broker()
        await service.publish(ROUTE, CHANNEL, projection(kind="event"), "authority")
        assert service.channels[(ROUTE, CHANNEL)]["snapshot"] is None
        assert_snapshot_cache(service.channels[(ROUTE, CHANNEL)])
        assert_accounting(service)
    asyncio.run(check())


def test_retained_size_rejection_does_not_allocate_a_serialized_candidate(monkeypatch):
    async def check():
        service = broker()
        await service.publish(ROUTE, CHANNEL, projection(), "authority")
        before, retained = deepcopy(service.channels), service.retained_bytes
        service.config.state_sse_max_snapshot_bytes = service.channels[(ROUTE, CHANNEL)]["snapshotBytes"] + 1
        def serialization_must_not_run(_):
            raise AssertionError("an already oversized snapshot was serialized")
        monkeypatch.setattr(channels, "canonical_json_bytes", serialization_must_not_run)
        with pytest.raises(channels.StateChannelPayloadTooLarge):
            await service.publish(ROUTE, CHANNEL, projection(2, {"larger": "x" * 2048}, "merge-patch"), "authority")
        assert service.channels == before and service.retained_bytes == retained
    asyncio.run(check())


@pytest.mark.parametrize("limit", ["snapshotBytes", "snapshotWireBytes"])
def test_lowered_limits_are_checked_even_for_unchanged_cached_snapshot(limit):
    async def check():
        service = broker()
        data = {"value": ("x" if limit == "snapshotBytes" else "\0") * 2048}
        await service.publish(ROUTE, CHANNEL, projection(data=data), "authority")
        state = service.channels[(ROUTE, CHANNEL)]
        before, retained = deepcopy(service.channels), service.retained_bytes
        other = "snapshotWireBytes" if limit == "snapshotBytes" else "snapshotBytes"
        assert state[limit] > state[other]
        service.config.state_sse_max_snapshot_bytes = state[limit] - 1
        with pytest.raises(channels.StateChannelPayloadTooLarge):
            await service.publish(ROUTE, CHANNEL, nonprojection("intent"), "reader")
        assert service.channels == before and service.retained_bytes == retained
        assert_accounting(service)
    asyncio.run(check())


@pytest.mark.parametrize("message", [projection(2, {"changed": "payload"}), nonprojection("intent")])
@pytest.mark.parametrize("asynchronous", [False, True])
def test_authorization_failure_preserves_snapshot_cache_replay_and_sequences(message, asynchronous):
    async def check():
        service = broker()
        await service.publish(ROUTE, CHANNEL, projection(), "authority")
        before, retained = deepcopy(service.channels), service.retained_bytes
        called = []
        def reject():
            called.append(True)
            assert service.channels == before
            raise RuntimeError("lease expired")
        async def reject_async():
            reject()
        authorize = reject_async if asynchronous else reject
        with pytest.raises(RuntimeError, match="lease expired"):
            await service.publish(ROUTE, CHANNEL, message, "authority", authorize=authorize)
        assert called == [True] and service.channels == before and service.retained_bytes == retained
        assert_accounting(service)
    asyncio.run(check())


def test_cache_field_allocation_fencing_and_pruning_are_fully_charged():
    async def check():
        service = broker()
        base = service._new_channel((ROUTE, CHANNEL))
        assert "snapshotWireBytes" in base
        assert base["retainedBytes"] == channels._retained_size(base) + channels._retained_size((ROUTE, CHANNEL))
        service.config.state_sse_max_retained_bytes = base["retainedBytes"] - 1
        assert not await service.enter(ROUTE, CHANNEL, "client")
        assert service.retained_bytes == 0 and service.channels == {}
        service.config.state_sse_max_retained_bytes = 33554432
        await service.publish(ROUTE, CHANNEL, projection(), "authority")
        await service.enter(ROUTE, CHANNEL, "authority")
        await service.enter(ROUTE, CHANNEL, "client")
        await service.fence(ROUTE, CHANNEL, 1)
        state = service.channels[(ROUTE, CHANNEL)]
        assert state["authorities"] == 1 and state["clients"] == 1
        assert state["snapshot"] is None and state["snapshotWireBytes"] == 0
        assert state["retainedBytes"] == channels._retained_size(state) + channels._retained_size((ROUTE, CHANNEL))
        assert_accounting(service)
        await service.leave(ROUTE, CHANNEL, "authority")
        await service.leave(ROUTE, CHANNEL, "client")
        state["lastActivity"] -= 10
        assert await service.prune() == 1 and service.retained_bytes == 0
        assert_accounting(service)
    asyncio.run(check())


def test_cached_wire_length_integer_growth_and_shrink_are_charged(monkeypatch):
    async def check():
        service = broker(state_sse_messages_per_channel=1, state_sse_max_snapshot_bytes=1 << 32,
                         state_sse_max_retained_bytes=1 << 33)
        baseline = service._new_channel((ROUTE, CHANNEL))["retainedBytes"]
        class WireLength:
            # Exercise integer-width accounting without allocating gigabyte data.
            def __len__(self):
                return length[0]
        length = [1 << 30]
        monkeypatch.setattr(channels, "canonical_json_bytes", lambda _: WireLength())
        await service.publish(ROUTE, CHANNEL, projection(), "authority")
        state = service.channels[(ROUTE, CHANNEL)]
        scalar_delta = sys.getsizeof(length[0]) - sys.getsizeof(0)
        expected = baseline + state["records"][0][1] + state["snapshotBytes"] + scalar_delta
        assert scalar_delta > 0 and state["retainedBytes"] == expected
        length[0] = 1
        await service.publish(ROUTE, CHANNEL, projection(2), "authority")
        assert state["snapshotWireBytes"] == 1
        assert state["retainedBytes"] == baseline + state["records"][0][1] + state["snapshotBytes"]
        assert_accounting(service)
    asyncio.run(check())
