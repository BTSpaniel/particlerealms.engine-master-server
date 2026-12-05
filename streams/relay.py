# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
The streams themselves: opening connections for a session and carrying bytes both ways.

``StreamRelay`` is the one object for the process: the policy, today's usage,
and who is connected. ``StreamSession`` is one client's WebSocket after its
handshake: it reads frames (see ``frames.py``) and owns that client's streams.

For each stream the session:

1. checks the host and port against the allow-list, and the limits;
2. resolves the name, refuses unless every address is public, and connects
   to that address (``addresses.py``);
3. runs two pumps, one each way, each sending only what the other end has
   given credit for;
4. counts every byte against the day's limits, and paces a Passport that is
   faster than its rate.

A stream that carries nothing for ``idleSeconds`` is reset. When the day's
limit is reached every stream of the session is reset with the reason
``LIMIT`` and no new one opens.

The resolver and the function that opens a connection are parameters, so the
tests can stand local servers in for the internet while every check still
runs.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque

from .addresses import AddressRefused, NameNotFound, resolve_public, system_resolve
from .frames import (BROKEN, CREDIT, DATA, DENIED, END, FAILED, IDLE, LIMIT, MAX_DATA, NOT_FOUND, OPEN, OPENED,
                     PROTOCOL_ERROR, REFUSED, RESET, UNREACHABLE, WINDOW, FrameError, decode, decode_open, encode,
                     encode_number, encode_reason, number)
from .policy import Policy
from .usage import ADDRESS, PASSPORT, TOTAL, Usage

FLUSH_SECONDS = 2.0
JANITOR_SECONDS = 2.0


async def open_connection(address: str, port: int):
    """Connect to an address already checked. Never given a name."""
    return await asyncio.open_connection(address, port, limit=WINDOW)


class _Pace:
    """A Passport's rate: how long to wait after carrying some bytes."""

    def __init__(self, rate: int, clock):
        self.rate, self.clock = rate, clock
        self.allowance, self.at = float(rate), clock()

    def delay(self, count: int) -> float:
        now = self.clock()
        self.allowance = min(float(self.rate), self.allowance + (now - self.at) * self.rate)
        self.at = now
        self.allowance -= count
        return 0.0 if self.allowance >= 0 else -self.allowance / self.rate


class StreamRelay:
    def __init__(self, policy: Policy, *, node_id: str, usage: Usage | None = None, resolve=system_resolve,
                 connect=open_connection, clock=time.monotonic, metrics=None):
        self.policy = policy
        self.node_id = node_id
        self.usage = usage if usage is not None else Usage(policy.database_path)
        self.resolve = resolve
        self.connect = connect
        self.clock = clock
        self.metrics = metrics
        self.sessions: dict[str, int] = {}          # Passport id -> sessions open
        self.session_count = 0
        self.paces: dict[str, _Pace] = {}
        self.opens: dict[str, deque] = {}
        self.live: set = set()                     # the StreamSessions open now
        self._flusher = None

    # ----- the process ---------------------------------------------------------------------------------

    async def start(self) -> None:
        if self._flusher is None:
            if self.usage.path is not None and self.usage.database is None:
                self.usage = Usage(self.usage.path, clock=self.usage.clock)
            self._flusher = asyncio.create_task(self._flush_loop())

    async def stop(self) -> None:
        task, self._flusher = self._flusher, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self.usage.close()

    async def _flush_loop(self) -> None:
        while True:
            await asyncio.sleep(FLUSH_SECONDS)
            try:
                self.usage.flush()
            except Exception:
                self.count_metric("stream_usage_flush_failures")

    def count_metric(self, name: str) -> None:
        if self.metrics is not None:
            self.metrics.increment(name)

    # ----- limits --------------------------------------------------------------------------------------

    def left(self, passport: str, address: str) -> int:
        """How many bytes may still be carried today for this Passport from this address."""
        limits = self.policy.limits
        return min(limits["bytesPerDayPerPassport"] - self.usage.used(PASSPORT, passport),
                   limits["bytesPerDayPerAddress"] - self.usage.used(ADDRESS, address),
                   limits["bytesPerDayGlobal"] - self.usage.used(TOTAL))

    def admit(self, passport: str) -> bool:
        """Count a new session in, unless there are too many."""
        limits = self.policy.limits
        if self.session_count >= limits["sessions"] or self.sessions.get(passport, 0) >= limits["sessionsPerPassport"]:
            return False
        self.session_count += 1
        self.sessions[passport] = self.sessions.get(passport, 0) + 1
        return True

    def release(self, passport: str) -> None:
        self.session_count -= 1
        count = self.sessions.get(passport, 0) - 1
        if count > 0:
            self.sessions[passport] = count
        else:
            self.sessions.pop(passport, None)
            self.paces.pop(passport, None)

    def may_open(self, passport: str) -> bool:
        """Whether this Passport may open another stream this minute. Counts it if so."""
        now, times = self.clock(), self.opens.setdefault(passport, deque())
        while times and now - times[0] >= 60:
            times.popleft()
        if len(times) >= self.policy.limits["opensPerMinutePerPassport"]:
            return False
        times.append(now)
        return True

    def carried(self, passport: str, address: str, count: int) -> float:
        """Count bytes carried. Returns how long the Passport must wait to keep to its rate."""
        self.usage.add(passport, address, count)
        pace = self.paces.get(passport)
        if pace is None:
            pace = self.paces[passport] = _Pace(self.policy.limits["bytesPerSecondPerPassport"], self.clock)
        return pace.delay(count)


class _Stream:
    __slots__ = ("number", "host", "port", "reader", "writer", "take", "give", "may_give", "outbox", "pending",
                 "last", "task", "pumps", "opened")

    def __init__(self, stream_number: int, host: str, port: int, now: float):
        self.number, self.host, self.port = stream_number, host, port
        self.reader = self.writer = None
        self.take = 0                       # bytes the client may still send
        self.give = 0                       # bytes the client will still take
        self.may_give = asyncio.Event()
        self.outbox: asyncio.Queue = asyncio.Queue()
        self.pending = 0                    # bytes written on, for which credit has not been given back yet
        self.last = now
        self.task = None
        self.pumps = ()
        self.opened = False


class StreamSession:
    """One client's streams. ``send`` is an async function that sends one binary frame to it."""

    def __init__(self, relay: StreamRelay, send, passport: str, address: str):
        self.relay, self.send = relay, send
        self.passport, self.address = passport, address
        self.streams: dict[int, _Stream] = {}
        self.last_number = 0
        self.closed = False
        relay.live.add(self)
        self._janitor = asyncio.create_task(self._watch())

    # ----- frames from the client ----------------------------------------------------------------------

    async def frame(self, data: bytes) -> None:
        """Take one frame from the client. Raises FrameError when the client breaks the protocol."""
        kind, stream_number, payload = decode(data)
        if kind == OPEN:
            await self._open(stream_number, payload)
            return
        if kind in (OPENED, FAILED):
            raise FrameError("frame-from-relay-only")
        stream = self.streams.get(stream_number)
        if stream is None:
            return                          # for a stream already gone: a reset may have crossed it on the way
        if kind == DATA:
            if not stream.opened or len(payload) > stream.take:
                await self._reset(stream, PROTOCOL_ERROR)
                return
            stream.take -= len(payload)
            stream.outbox.put_nowait(payload)
        elif kind == CREDIT:
            stream.give = min(stream.give + number(payload), 16 * WINDOW)
            stream.may_give.set()
        elif kind == END:
            stream.outbox.put_nowait(None)
        elif kind == RESET:
            await self._reset(stream, BROKEN, tell=False)

    async def _open(self, stream_number: int, payload: bytes) -> None:
        if stream_number <= self.last_number:
            raise FrameError("stream-number-reused")
        self.last_number = stream_number
        relay = self.relay
        try:
            host, port = decode_open(payload)
        except FrameError:
            await self.send(encode_reason(FAILED, stream_number, DENIED))
            return
        if not relay.policy.allows(host, port):
            relay.count_metric("stream_host_denials")
            await self.send(encode_reason(FAILED, stream_number, DENIED))
            return
        if (len(self.streams) >= relay.policy.limits["streamsPerSession"] or relay.left(self.passport, self.address) <= 0
                or not relay.may_open(self.passport)):
            relay.count_metric("stream_limit_refusals")
            await self.send(encode_reason(FAILED, stream_number, LIMIT))
            return
        stream = self.streams[stream_number] = _Stream(stream_number, host, port, relay.clock())
        stream.task = asyncio.create_task(self._run(stream))

    # ----- one stream ----------------------------------------------------------------------------------

    async def _run(self, stream: _Stream) -> None:
        relay, seconds = self.relay, self.relay.policy.limits["connectSeconds"]
        reason = None
        try:
            async with asyncio.timeout(seconds):
                address = await resolve_public(stream.host, stream.port, relay.resolve)
                stream.reader, stream.writer = await relay.connect(address, stream.port)
        except AddressRefused:
            relay.count_metric("stream_address_refusals")
            reason = DENIED
        except NameNotFound:
            reason = NOT_FOUND
        except ConnectionRefusedError:
            reason = REFUSED
        except (OSError, TimeoutError):
            reason = UNREACHABLE
        if reason is not None:
            self.streams.pop(stream.number, None)
            await self._send_quietly(encode_reason(FAILED, stream.number, reason))
            return
        if self.streams.get(stream.number) is not stream:       # reset while it was opening
            stream.writer.transport.abort()
            return
        relay.count_metric("streams_opened")
        stream.take = WINDOW
        stream.opened = True
        stream.last = relay.clock()
        try:
            await self.send(encode_number(OPENED, stream.number, WINDOW))
            stream.pumps = (asyncio.create_task(self._far_to_client(stream)), asyncio.create_task(self._client_to_far(stream)))
            done, _ = await asyncio.wait(stream.pumps, return_when=asyncio.FIRST_EXCEPTION)
            for pump in done:
                pump.result()               # raises what a pump raised
        except _Over as over:
            await self._reset(stream, over.reason)
            return
        except (OSError, EOFError, RuntimeError):
            await self._reset(stream, BROKEN)
            return
        # Both directions finished in order: the stream is over, with nothing to say.
        if self.streams.pop(stream.number, None) is stream:
            stream.writer.close()

    async def _far_to_client(self, stream: _Stream) -> None:
        # One piece is read ahead of the client's credit and held, so the far end's finish is seen even when the
        # credit has run out just then: END carries no bytes and needs none. The reader itself holds at most a window.
        held = b""
        while True:
            if not held:
                held = await stream.reader.read(MAX_DATA)
                if not held:
                    await self.send(encode(END, stream.number))
                    return
            while stream.give <= 0:
                stream.may_give.clear()
                await stream.may_give.wait()
            piece, held = held[:stream.give], held[stream.give:]
            stream.give -= len(piece)
            allowed, wait = self._reserve(stream, len(piece))
            await self.send(encode(DATA, stream.number, piece[:allowed]))
            await self._after_forward(allowed, len(piece), wait)

    async def _client_to_far(self, stream: _Stream) -> None:
        while True:
            data = await stream.outbox.get()
            if data is None:
                if stream.writer.can_write_eof():
                    stream.writer.write_eof()
                return
            allowed, wait = self._reserve(stream, len(data))
            stream.writer.write(data[:allowed])
            await stream.writer.drain()
            await self._after_forward(allowed, len(data), wait)
            stream.pending += len(data)
            # Credit goes back once the bytes have gone on, a quarter of a window at a time or when there is nothing waiting.
            if stream.pending >= WINDOW // 4 or stream.outbox.empty():
                grant, stream.pending = stream.pending, 0
                stream.take += grant
                await self.send(encode_number(CREDIT, stream.number, grant))

    def _reserve(self, stream: _Stream, count: int) -> tuple[int, float]:
        """Check and debit all three counters on the owning event loop before yielding."""
        relay = self.relay
        stream.last = relay.clock()
        allowed = min(count, max(0, relay.left(self.passport, self.address)))
        if not allowed:
            relay.count_metric("stream_limit_resets")
            raise _Over(LIMIT)
        return allowed, relay.carried(self.passport, self.address, allowed)

    async def _after_forward(self, allowed: int, requested: int, wait: float) -> None:
        if allowed < requested:
            self.relay.count_metric("stream_limit_resets")
            raise _Over(LIMIT)
        if wait > 0:
            await asyncio.sleep(wait)

    async def _send_quietly(self, frame: bytes) -> None:
        try:
            await self.send(frame)
        except Exception:
            pass                            # the client has gone; the socket's own loop will see it

    async def _reset(self, stream: _Stream, reason: int, tell: bool = True) -> None:
        """End a stream at once, whatever it was doing."""
        if self.streams.pop(stream.number, None) is not stream:
            return
        current = asyncio.current_task()
        for task in (*stream.pumps, stream.task):
            if task is not None and task is not current and not task.done():
                task.cancel()
        if stream.writer is not None:
            stream.writer.transport.abort()
        if tell:
            await self._send_quietly(encode_reason(RESET, stream.number, reason))

    # ----- the session ---------------------------------------------------------------------------------

    async def _watch(self) -> None:
        """Reset streams that have carried nothing for too long, and all of them when the day's limit is reached."""
        relay = self.relay
        idle = relay.policy.limits["idleSeconds"]
        while True:
            await asyncio.sleep(min(JANITOR_SECONDS, idle / 2))
            now = relay.clock()
            over = relay.left(self.passport, self.address) <= 0
            for stream in list(self.streams.values()):
                if over:
                    await self._reset(stream, LIMIT)
                elif now - stream.last > idle:
                    relay.count_metric("stream_idle_resets")
                    await self._reset(stream, IDLE)

    async def close(self) -> None:
        """The client has gone: every stream goes with it."""
        if self.closed:
            return
        self.closed = True
        self.relay.live.discard(self)
        self._janitor.cancel()
        for stream in list(self.streams.values()):
            await self._reset(stream, BROKEN, tell=False)
        await asyncio.gather(self._janitor, return_exceptions=True)


class _Over(Exception):
    """A stream must end for a reason of the relay's own."""

    def __init__(self, reason: int):
        super().__init__(reason)
        self.reason = reason
