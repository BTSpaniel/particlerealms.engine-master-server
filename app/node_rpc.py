# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Bounded fragmented RPC on authenticated node links; no extra public listener."""

from __future__ import annotations

import asyncio
import base64
from contextvars import ContextVar
import math
import re
import sys
import time
import uuid

from .canonical import canonical_json_bytes
from .hub import REPLAY_NODE_RPC
from .state_channel_relay_leases import RelayLeaseError
from .strict_json import StrictJsonError, loads_strict


NODE_RPC_MESSAGE = "STATE_CHANNEL_RPC_CHUNK"


class NodeRpc:
    def __init__(self, mesh):
        self.mesh = mesh
        self.handler = None
        self.handlers = {}
        self.pending = {}
        self.incoming = {}
        self.calls = set()
        self.workers = set()
        self._queued_starts = set()
        self._owner_context = ContextVar("node_rpc_owner", default=None)
        self._stopping = False
        self.reserved_bytes = 0
        cfg = mesh.config
        self.max_payload = min(cfg.state_sse_max_retained_bytes,
                               max(2 * cfg.state_sse_max_snapshot_bytes, 2 * cfg.state_sse_max_message_bytes) + 65536)
        self.max_bytes = cfg.state_sse_max_retained_bytes
        self.chunk_bytes = max(128, min(16384, (cfg.max_frame_bytes - 1024) // 2))
        self.timeout = cfg.state_sse_heartbeat_seconds + cfg.node_mesh_ack_timeout_seconds + 2

    def _reserve(self, size):
        if size > self.max_payload or self.reserved_bytes + size > self.max_bytes:
            raise RelayLeaseError("node-rpc-capacity", 503)
        self.reserved_bytes += size

    def prune(self):
        for key, assembly in list(self.incoming.items()):
            if time.monotonic() - assembly["started"] > self.timeout:
                self.reserved_bytes -= assembly["total"]
                self.incoming.pop(key, None)

    async def _send(self, node_id, call_id, value, *, response=False):
        raw = canonical_json_bytes(value)
        self._reserve(len(raw))
        try:
            connection = self.mesh.connections.get(node_id)
            if connection is None:
                raise RelayLeaseError("node-rpc-peer-unavailable", 503)
            count = max(1, math.ceil(len(raw) / self.chunk_bytes))
            for index in range(count):
                payload = {**self.mesh.v3._context(), "callId": call_id, "response": response,
                           "index": index, "count": count, "totalBytes": len(raw),
                           "data": base64.b64encode(raw[index * self.chunk_bytes:(index + 1) * self.chunk_bytes]).decode("ascii")}
                if not await self.mesh._bounded_send(connection, self.mesh._message(NODE_RPC_MESSAGE, payload)):
                    raise RelayLeaseError("node-rpc-send-failed", 503)
        finally:
            self.reserved_bytes -= len(raw)

    async def call(self, node_id, operation, payload):
        self.prune()
        if self._stopping or self.mesh._stopping:
            raise RelayLeaseError("node-rpc-service-unavailable", 503)
        if ((node_id != self.mesh.config.node_id and node_id not in self.mesh.trusted)
                or self.mesh._pending_operation_count() >= self.mesh.config.node_mesh_max_pending_operations):
            raise RelayLeaseError("node-rpc-peer-or-capacity", 503)
        # Own only this RPC's work, so shutdown can join reservation cleanup
        # without cancelling the caller's unrelated work or process tree.
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.timeout
        enqueued_at = (time.perf_counter() if node_id == self.mesh.config.node_id
                       and operation in ("publish", "publish.batch") else None)
        eager_factory = getattr(asyncio, "eager_task_factory", None)
        caller = asyncio.current_task()
        inherited_owner = self._owner_context.get()
        eager = (sys.version_info >= (3, 12) and loop.get_task_factory() is None and callable(eager_factory)
                 and enqueued_at is not None and not self._queued_starts
                 and caller is not None and not caller.cancelling()
                 and caller not in self.calls and caller not in self.workers
                 and inherited_owner not in self.calls and inherited_owner not in self.workers)
        # A queued owner/remote RPC must start before a later eager publication.
        # The token lasts until _call starts, even if no reservation exists yet.
        start_token = object()
        self._queued_starts.add(start_token)
        coroutine = self._call(node_id, operation, payload, deadline, enqueued_at, start_token)
        try:
            task = eager_factory(loop, coroutine) if eager else asyncio.create_task(coroutine)
        except BaseException:
            self._queued_starts.discard(start_token)
            coroutine.close()
            raise
        if not task.done():
            self.calls.add(task)
        try:
            return await task
        finally:
            self.calls.discard(task)
            self._queued_starts.discard(start_token)

    async def _call(self, node_id, operation, payload, deadline, enqueued_at=None, start_token=None):
        self.calls.add(asyncio.current_task())
        self._queued_starts.discard(start_token)
        owned_task = asyncio.current_task()
        owner_token = self._owner_context.set(owned_task)
        call_id, future = None, None
        try:
            if enqueued_at is not None:
                # Observe the original queue origin for both eager and queued
                # tasks. A cancellation before execution has no queue sample.
                metric = ("state_sse_rpc_local_batch_queue_seconds" if operation == "publish.batch"
                          else "state_sse_rpc_local_publish_queue_seconds")
                self.mesh.metrics.observe(metric, max(0.0, time.perf_counter() - enqueued_at))
            # One deadline covers lock contention, every outgoing fragment and
            # the reply. Local dispatch must not bypass that same bound.
            if asyncio.get_running_loop().time() >= deadline:
                raise asyncio.TimeoutError
            async with asyncio.timeout_at(deadline):
                if node_id == self.mesh.config.node_id:
                    handler = self.handlers.get(operation, self.handler) if isinstance(operation, str) else self.handler
                    if handler is None:
                        raise RelayLeaseError("node-rpc-service-unavailable", 503)
                    return await handler(node_id, operation, payload)
                call_id = uuid.uuid4().hex
                future = asyncio.get_running_loop().create_future()
                self.pending[call_id] = (node_id, future)
                await self._send(node_id, call_id, {"operation": operation, "payload": payload})
                result = await future
            if not isinstance(result, dict) or set(result) not in ({"ok", "value"}, {"ok", "error", "status"}, {"ok", "error", "status", "retryAfterSeconds"}):
                raise RelayLeaseError("node-rpc-response-invalid", 503)
            if result["ok"] is not True:
                status = result.get("status")
                raise RelayLeaseError(str(result.get("error", "node-rpc-failed"))[:256], status if type(status) is int and 400 <= status <= 599 else 503,
                                      retry_after_seconds=result.get("retryAfterSeconds"))
            return result["value"]
        except asyncio.TimeoutError as exc:
            raise RelayLeaseError("node-rpc-timeout", 503) from exc
        finally:
            if call_id is not None:
                self.pending.pop(call_id, None)
            if future is not None and not future.done():
                future.cancel()
            self._owner_context.reset(owner_token)
            self.calls.discard(owned_task)

    async def handle(self, node_id, payload):
        if self._stopping or self.mesh._stopping:
            return
        self.prune()
        if node_id not in self.mesh.trusted or not self.mesh.v3._context_matches(payload):
            return
        call_id, response = payload.get("callId"), payload.get("response")
        index, count, total = payload.get("index"), payload.get("count"), payload.get("totalBytes")
        if (not isinstance(call_id, str) or re.fullmatch(r"[0-9a-f]{32}", call_id) is None or type(response) is not bool
            or any(type(value) is not int for value in (index, count, total))
            or not 0 < total <= self.max_payload or not 0 <= index < count <= math.ceil(self.max_payload / self.chunk_bytes)
            or count != math.ceil(total / self.chunk_bytes)):
            return
        pending = self.pending.get(call_id)
        if response and (pending is None or pending[0] != node_id):
            return
        key = (node_id, call_id, response)
        try:
            encoded = payload.get("data")
            if not isinstance(encoded, str) or len(encoded) > 4 * math.ceil(self.chunk_bytes / 3):
                return
            chunk = base64.b64decode(encoded, validate=True)
            if len(chunk) != min(self.chunk_bytes, total - index * self.chunk_bytes):
                return
        except ValueError:
            return
        assembly = self.incoming.get(key)
        if assembly is None:
            if index != 0 or sum(item[0] == node_id for item in self.incoming) >= 8:
                return
            if not response and (len(self.workers) >= min(128, self.mesh.config.node_mesh_max_pending_operations)
                                 or not self.mesh.hub.check_and_mark_seen(
                                     f"node-rpc:{node_id}:{call_id}", self.timeout * 2,
                                     domain=REPLAY_NODE_RPC, principal=node_id,
                                 )):
                return
            try:
                self._reserve(total)
            except RelayLeaseError:
                return
            assembly = {"started": time.monotonic(), "total": total, "count": count, "next": 0, "data": bytearray()}
            self.incoming[key] = assembly
        if assembly["next"] != index or assembly["total"] != total or assembly["count"] != count:
            self.reserved_bytes -= assembly["total"]
            self.incoming.pop(key, None)
            return
        assembly["data"].extend(chunk)
        assembly["next"] += 1
        if assembly["next"] != count:
            return
        self.incoming.pop(key, None)
        try:
            value = loads_strict(assembly["data"], max_bytes=self.max_payload,
                                max_depth=self.mesh.config.max_json_depth + 8,
                                max_nodes=max(self.mesh.config.max_json_nodes + 128, self.max_payload // 8),
                                max_string_bytes=self.max_payload)
        except StrictJsonError:
            self.reserved_bytes -= total
            return
        if response:
            self.reserved_bytes -= total
            if not pending[1].done():
                pending[1].set_result(value)
            return
        if len(self.workers) >= min(128, self.mesh.config.node_mesh_max_pending_operations):
            self.reserved_bytes -= total
            return
        # Fully assembled incoming work owns an ordering slot before its worker
        # starts, just like an outgoing call. Cancellation before first entry
        # must also release the assembly reservation that _dispatch never saw.
        start_token = object()
        self._queued_starts.add(start_token)
        def release_unstarted(task=None):
            if task is not None:
                self.workers.discard(task)
            if start_token in self._queued_starts:
                self._queued_starts.discard(start_token)
                self.reserved_bytes -= total
        coroutine = self._dispatch(node_id, call_id, value, total, assembly["started"], start_token)
        try:
            task = asyncio.create_task(coroutine)
        except BaseException:
            release_unstarted()
            coroutine.close()
            raise
        if not task.done():
            self.workers.add(task)
        task.add_done_callback(release_unstarted)

    async def _dispatch(self, node_id, call_id, value, reserved, started, start_token=None):
        self.workers.add(asyncio.current_task())
        self._queued_starts.discard(start_token)
        owned_task = asyncio.current_task()
        owner_token = self._owner_context.set(owned_task)
        try:
            # Receiving fragments consumes the same budget as executing the
            # operation and sending its response; no fragment renews the timer.
            remaining = max(0, self.timeout - (time.monotonic() - started))
            if remaining <= 0:
                raise asyncio.TimeoutError
            async with asyncio.timeout(remaining):
                try:
                    if not isinstance(value, dict) or set(value) != {"operation", "payload"} or not isinstance(value["operation"], str):
                        raise RelayLeaseError("node-rpc-request-invalid", 400)
                    handler = self.handlers.get(value["operation"], self.handler)
                    if handler is None:
                        raise RelayLeaseError("node-rpc-service-unavailable", 503)
                    response_allowance = min(1, remaining / 2)
                    result = {"ok": True, "value": await asyncio.wait_for(handler(node_id, value["operation"], value["payload"]), remaining - response_allowance)}
                except Exception as exc:
                    self.mesh.metrics.increment("node_rpc_failures")
                    result = {"ok": False, "error": getattr(exc, "code", "node-rpc-operation-failed"), "status": getattr(exc, "status", 503)}
                    retry_after = getattr(exc, "retry_after_seconds", None)
                    if type(retry_after) is int:
                        result["retryAfterSeconds"] = retry_after
                await self._send(node_id, call_id, result, response=True)
        except (asyncio.TimeoutError, RelayLeaseError, ValueError):
            self.mesh.metrics.increment("node_rpc_response_failures")
        finally:
            self.reserved_bytes -= reserved
            self._owner_context.reset(owner_token)
            self.workers.discard(owned_task)

    async def stop(self):
        caller, inherited_owner = asyncio.current_task(), self._owner_context.get()
        if (caller in self.calls or caller in self.workers
                or inherited_owner in self.calls or inherited_owner in self.workers):
            raise RelayLeaseError("node-rpc-reentrant-stop", 409)
        self._stopping = True
        try:
            owned = tuple(self.calls | self.workers)
            for task in owned:
                task.cancel()
            await asyncio.gather(*owned, return_exceptions=True)
            for _, future in self.pending.values():
                if not future.done():
                    future.cancel()
            self.pending.clear()
            self.calls.clear()
            self.workers.clear()
            self._queued_starts.clear()
            self.incoming.clear()
            self.reserved_bytes = 0
        finally:
            self._stopping = False
