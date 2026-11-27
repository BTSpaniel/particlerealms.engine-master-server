# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""In-memory regressions for scoped State Channel notifications and wait bounds."""

import asyncio
import time

import pytest

from app.state_channel_relay_leases import RelayLeaseError
from tests.test_state_channel_broker_bounds import CHANNEL, ROUTE, broker, projection


async def pending_poll(service, route=ROUTE, channel=CHANNEL, *, after=0, generation=None):
    task = asyncio.create_task(service.wait_after(route, channel, after, "client", "reader", generation))
    await asyncio.sleep(0)
    # The broker task enters first; acquiring its commit lock afterward proves
    # that the pending poll released that lock to wait before we publish.
    async with service.condition:
        pass
    return task


async def cancel_polls(*tasks):
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


@pytest.mark.parametrize("other", [("b" * 64, CHANNEL), (ROUTE, "other/state")])
def test_unrelated_publication_does_not_complete_a_pending_poll(other):
    async def check():
        service = broker(state_sse_heartbeat_seconds=10)
        assert await service.enter(ROUTE, CHANNEL, "client")
        waiting = await pending_poll(service)
        try:
            await service.publish(*other, {**projection(), "channelId": other[1]}, "authority")
            completed, _ = await asyncio.wait({waiting}, timeout=0.05)
            assert not completed, "An unrelated publication completed this channel's pending poll before its heartbeat"
            await service.publish(ROUTE, CHANNEL, projection(), "authority")
            result = await asyncio.wait_for(waiting, 1)
            assert [record["message"]["channelId"] for record in result["records"]] == [CHANNEL]
            assert result["cursor"] == 1
        finally:
            await cancel_polls(waiting)

    asyncio.run(check())


def test_fence_wakes_only_its_scope_with_a_generation_reset():
    async def check():
        service = broker(state_sse_heartbeat_seconds=10)
        other = "b" * 64
        for route in (ROUTE, other):
            await service.publish(route, CHANNEL, projection(), "authority")
        original = service.channels[(ROUTE, CHANNEL)]["generation"]
        other_generation = service.channels[(other, CHANNEL)]["generation"]
        target = await pending_poll(service, after=1, generation=original)
        unrelated = await pending_poll(service, other, after=1, generation=other_generation)
        try:
            await service.fence(ROUTE, CHANNEL, 1)
            result = await asyncio.wait_for(target, 1)
            assert result["control"]["reason"] == "generation-changed"
            assert result["generation"] != original and result["records"] == []
            completed, _ = await asyncio.wait({unrelated}, timeout=0.05)
            assert not completed, "An unrelated ownership fence completed this channel's pending poll"
        finally:
            await cancel_polls(target, unrelated)

    asyncio.run(check())


def test_publish_before_poll_suspends_is_not_lost():
    async def check():
        service = broker(state_sse_heartbeat_seconds=10)
        waiting = asyncio.create_task(service.wait_after(ROUTE, CHANNEL, 0, "client", "reader"))
        try:
            await service.publish(ROUTE, CHANNEL, projection(), "authority")
            result = await asyncio.wait_for(waiting, 1)
            assert [record["id"] for record in result["records"]] == [1]
        finally:
            await cancel_polls(waiting)

    asyncio.run(check())


def test_quiet_poll_still_returns_at_its_heartbeat_deadline():
    async def check():
        heartbeat = 0.1
        service = broker(state_sse_heartbeat_seconds=heartbeat)
        loop = asyncio.get_running_loop()
        started = loop.time()
        result = await asyncio.wait_for(service.wait_after(ROUTE, CHANNEL, 0, "client", "reader"), 1)
        # asyncio may dispatch a timer one monotonic-clock tick early; Windows
        # Python 3.12 uses a coarse tick even when perf_counter is high resolution.
        resolution = time.get_clock_info("monotonic").resolution
        assert loop.time() - started >= heartbeat - max(resolution, 0.000001)
        assert result == {"records": [], "cursor": 0, "generation": None, "control": None}
        assert service._pending_waits == 0 and service._wait_scopes == {}

    asyncio.run(check())


def test_pending_waits_are_bounded_and_cancellation_releases_capacity():
    async def check():
        service = broker(state_sse_heartbeat_seconds=10, state_sse_max_connections=2)
        first = await pending_poll(service)
        second = await pending_poll(service)
        third = None
        try:
            assert service._pending_waits == 2 and len(service._wait_scopes) == 1
            assert service.retained_bytes == 0 and service.channels == {}
            with pytest.raises(RelayLeaseError) as rejected:
                await service.wait_after("b" * 64, CHANNEL, 0, "client", "reader")
            assert rejected.value.code == "state-stream-wait-capacity"
            assert rejected.value.status == 503 and rejected.value.retry_after_seconds == 1
            assert service._pending_waits == 2 and len(service._wait_scopes) == 1
            await cancel_polls(first)
            assert service._pending_waits == 1 and service._wait_scopes[(ROUTE, CHANNEL)][1] == 1
            third = await pending_poll(service, "b" * 64)
            assert service._pending_waits == 2 and len(service._wait_scopes) == 2
        finally:
            await cancel_polls(first, second, *([third] if third is not None else []))
        assert service._pending_waits == 0 and service._wait_scopes == {}
        service.config.state_sse_heartbeat_seconds = 0.001
        for index in range(12):
            await service.wait_after(f"{index:064x}", CHANNEL, 0, "client", "reader")
            assert service._pending_waits == 0 and service._wait_scopes == {}
        assert service.retained_bytes == 0 and service.channels == {}

    asyncio.run(check())


def test_one_timeout_does_not_remove_another_waiter_in_the_same_scope():
    async def check():
        service = broker(state_sse_heartbeat_seconds=10)
        first = await pending_poll(service)
        service.config.state_sse_heartbeat_seconds = 0.005
        second = await pending_poll(service)
        try:
            assert (await asyncio.wait_for(second, 1))["records"] == []
            assert service._pending_waits == 1 and service._wait_scopes[(ROUTE, CHANNEL)][1] == 1
            assert not first.done()
            await service.publish(ROUTE, CHANNEL, projection(), "authority")
            assert [record["id"] for record in (await asyncio.wait_for(first, 1))["records"]] == [1]
        finally:
            await cancel_polls(first, second)
        assert service._pending_waits == 0 and service._wait_scopes == {}

    asyncio.run(check())


def test_cancellation_racing_notification_releases_all_wait_bookkeeping():
    async def check():
        service = broker(state_sse_heartbeat_seconds=10)
        for sequence in range(1, 13):
            waiting = await pending_poll(service, after=sequence - 1)
            try:
                await service.publish(ROUTE, CHANNEL, projection(sequence), "authority")
            finally:
                await cancel_polls(waiting)
            assert service._pending_waits == 0 and service._wait_scopes == {}
            assert service.retained_bytes == sum(state["retainedBytes"] for state in service.channels.values())

    asyncio.run(check())
