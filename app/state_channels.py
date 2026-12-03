# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Route-authorized, bounded SSE/HTTP transport for Particle State Channels."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import re
import secrets
import sys
import time
from collections import deque
from copy import deepcopy
from dataclasses import dataclass

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from .canonical import canonical_json_bytes
from .config import Config
from .hub import Hub
from .metrics import Metrics
from .session_crypto import verify_signature
from .state_channel_relay_leases import RelayLeaseError
from .strict_json import StrictJsonError, loads_strict
from .trust import NodeTrust
from .v2 import AdmissionLimiter, _bounded_json_request


STATE_CHANNEL_BASE = "/_api/state-channels/v1"
CHANNEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
ROUTE_TAG = re.compile(r"^[0-9a-f]{64}$")
LEASE_REQUEST_FORMAT = "particle-state-channel-lease-request/1"
MAX_TOKEN_BYTES = 8192
MAX_CLIENT_ID_BYTES = 128
STATE_CHANNEL_MESSAGE_VERSIONS = (2, 1)
STATE_CHANNEL_V2_FORMAT = "particle-state-channel-message/2"
STATE_CHANNEL_CONTROL_FORMAT = "particle-state-channel-control/1"
STATE_CHANNEL_PUBLICATION_BATCH_FORMAT = "particle-state-channel-publications/1"
MAX_PUBLICATION_BATCH_MESSAGES = 32
MAX_PUBLICATION_BATCH_BYTES = 32768
GENERATION_ID = re.compile(r"^[0-9a-f]{32}$")


class StateChannelPayloadTooLarge(ValueError):
    """A cumulative snapshot exceeds the configured retained-size boundary."""


@dataclass(frozen=True)
class StateChannelSubscriber:
    """Quota identity derived only from verified, signed lease claims."""

    route_tag: str
    channel_id: str
    role: str
    key_hash: str
    lease_hash: str
    edge_id: str | None = None

    @classmethod
    def from_lease(cls, lease: dict, *, edge_id: str | None = None) -> StateChannelSubscriber:
        claims = lease["payload"]
        return cls(
            route_tag=claims["routeTag"],
            channel_id=claims["channelId"],
            role=claims["role"],
            key_hash=claims["keyHash"],
            # Hash the signed payload rather than its ECDSA encoding so an
            # equivalent high/low-S signature cannot become another lease.
            lease_hash=hashlib.sha256(canonical_json_bytes(claims)).hexdigest(),
            edge_id=edge_id,
        )


def _retained_size(value) -> int:
    """Conservative owned-object accounting; shared references count separately."""
    pending = [value]
    total = 0
    while pending:
        current = pending.pop()
        total += sys.getsizeof(current)
        if isinstance(current, dict):
            for key, child in current.items():
                pending.extend((key, child))
        elif isinstance(current, (list, tuple, deque)):
            pending.extend(current)
    return total


def _bounded_text(value, maximum: int) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= maximum


def _optional_bounded_text(value, maximum: int) -> bool:
    return value is None or (isinstance(value, str) and len(value) <= maximum)


def _nonnegative_integer(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _optional_nonnegative_integer(value) -> bool:
    return value is None or _nonnegative_integer(value)


def _valid_timestamp(value) -> bool:
    try:
        return isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0 and math.isfinite(value)
    except OverflowError:
        return False


def _merge_patch(target, patch):
    if not isinstance(patch, dict):
        return deepcopy(patch)
    result = deepcopy(target) if isinstance(target, dict) else {}
    for key, value in patch.items():
        if key in {"__proto__", "prototype", "constructor"}:
            raise ValueError("unsafe state channel key")
        if value is None:
            result.pop(key, None)
        elif isinstance(value, dict):
            result[key] = _merge_patch(result.get(key), value)
        else:
            result[key] = deepcopy(value)
    return result


def _valid_message(message, channel_id: str, expected: set[str]) -> bool:
    if not isinstance(message, dict) or type(message.get("version")) is not int or message.get("version") not in STATE_CHANNEL_MESSAGE_VERSIONS:
        return False
    if message.get("version") == 2 and message.get("format") != STATE_CHANNEL_V2_FORMAT:
        return False
    if not isinstance(message.get("kind"), str) or message["kind"] not in expected or message.get("channelId") != channel_id:
        return False
    if message["kind"] == "intent":
        return (
            _bounded_text(message.get("id"), 256)
            and _bounded_text(message.get("clientId"), MAX_CLIENT_ID_BYTES)
            and _bounded_text(message.get("action"), 96)
            and "payload" in message
            and "expectedRevision" in message
            and _optional_nonnegative_integer(message.get("expectedRevision"))
            and "authorityEpoch" in message
            and _optional_nonnegative_integer(message.get("authorityEpoch"))
            and "createdAt" in message
            and _valid_timestamp(message.get("createdAt"))
        )
    if message["kind"] == "projection":
        return (
            _bounded_text(message.get("id"), 256)
            and isinstance(message.get("projectionKind"), str) and message["projectionKind"] in {"snapshot", "merge-patch", "event"}
            and "data" in message
            and _nonnegative_integer(message.get("revision"))
            and _nonnegative_integer(message.get("sequence"))
            and _bounded_text(message.get("authorityId"), 256)
            and _nonnegative_integer(message.get("authorityEpoch"))
            and "causedBy" in message
            and _optional_bounded_text(message.get("causedBy"), 256)
            and "createdAt" in message
            and _valid_timestamp(message.get("createdAt"))
        )
    return (
        _bounded_text(message.get("id"), 256)
        and _bounded_text(message.get("intentId"), 256)
        and _bounded_text(message.get("clientId"), MAX_CLIENT_ID_BYTES)
        and isinstance(message.get("status"), str) and message["status"] in {"accepted", "rejected", "duplicate"}
        and "reason" in message
        and _optional_bounded_text(message.get("reason"), 1024)
        and _nonnegative_integer(message.get("revision"))
        and _nonnegative_integer(message.get("sequence"))
        and _nonnegative_integer(message.get("authorityEpoch"))
        and "createdAt" in message
        and _valid_timestamp(message.get("createdAt"))
    )


def publication_batch_limits(config) -> tuple[int, int]:
    return (min(MAX_PUBLICATION_BATCH_MESSAGES, config.state_sse_messages_per_channel),
            min(MAX_PUBLICATION_BATCH_BYTES, config.state_sse_max_message_bytes))


def valid_publication_batch(envelope, channel_id: str, config) -> bool:
    """Keep the envelope version separate from unchanged V1/V2 messages."""
    maximum, _ = publication_batch_limits(config)
    valid = (isinstance(envelope, dict) and set(envelope) == {"format", "messages"}
            and envelope.get("format") == STATE_CHANNEL_PUBLICATION_BATCH_FORMAT
            and isinstance(envelope.get("messages"), list)
            and 1 <= len(envelope["messages"]) <= maximum
            and all(_valid_message(message, channel_id, {"projection", "receipt"})
                    for message in envelope["messages"]))
    if not valid:
        return False
    try:
        for message in envelope["messages"]:
            loads_strict(canonical_json_bytes(message), max_bytes=config.state_sse_max_message_bytes,
                         max_depth=16, max_nodes=512, max_string_bytes=config.state_sse_max_message_bytes)
    except (StrictJsonError, ValueError, TypeError, RecursionError, OverflowError):
        return False
    return True


def _token_encode(lease: dict) -> str:
    encoded = base64.urlsafe_b64encode(canonical_json_bytes(lease)).decode("ascii")
    return encoded.rstrip("=")


def _token_decode(token: str) -> dict | None:
    if not isinstance(token, str) or not 1 <= len(token) <= MAX_TOKEN_BYTES:
        return None
    try:
        padding = "=" * ((4 - len(token) % 4) % 4)
        raw = base64.b64decode(token + padding, altchars=b"-_", validate=True)
        if len(raw) > MAX_TOKEN_BYTES:
            return None
        value = json.loads(raw.decode("utf-8"))
        return value if isinstance(value, dict) else None
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError, RecursionError):
        return None


class StateChannelBroker:
    """Route-isolated ephemeral replay with bounded retention and atomic writes."""

    def __init__(self, config: Config, metrics: Metrics):
        self.config = config
        self.metrics = metrics
        self.channels: dict[tuple[str, str], dict] = {}
        self._commit_lock = asyncio.Lock()
        self.condition = asyncio.Condition(self._commit_lock)
        # Only active polls own these entries. Sharing the commit lock makes
        # checking replay, registering a wait and publishing notification atomic.
        self._wait_scopes: dict[tuple[str, str], tuple[asyncio.Condition, int]] = {}
        self._pending_waits = 0
        self.connections = 0
        self._active_subscribers: dict[StateChannelSubscriber, int] = {}
        self._connections_by_key: dict[str, int] = {}
        self._connections_by_lease: dict[str, int] = {}
        self._connections_by_route: dict[str, int] = {}
        self._connections_by_edge: dict[str, int] = {}
        self.retained_bytes = 0

    @staticmethod
    def _increment_count(counts: dict, key) -> None:
        counts[key] = counts.get(key, 0) + 1

    @staticmethod
    def _decrement_count(counts: dict, key) -> None:
        remaining = counts.get(key, 0) - 1
        if remaining > 0:
            counts[key] = remaining
        else:
            counts.pop(key, None)

    def _subscriber_capacity_available(self, subscriber: StateChannelSubscriber) -> bool:
        if self.connections >= self.config.state_sse_max_connections:
            return False
        # The final reserve accepts only a first stream for a new signed key.
        # Existing principals cannot consume capacity held for newcomers.
        reserve_at = self.config.state_sse_max_connections - self.config.state_sse_reserved_connections
        if self.connections >= reserve_at and self._connections_by_key.get(subscriber.key_hash, 0) > 0:
            return False
        quotas = (
            (self._connections_by_key, subscriber.key_hash, self.config.state_sse_max_connections_per_key),
            (self._connections_by_lease, subscriber.lease_hash, self.config.state_sse_max_connections_per_lease),
            (self._connections_by_route, subscriber.route_tag, self.config.state_sse_max_connections_per_route),
        )
        if any(counts.get(key, 0) >= limit for counts, key, limit in quotas):
            return False
        return (subscriber.edge_id is None
                or self._connections_by_edge.get(subscriber.edge_id, 0)
                < self.config.state_sse_max_connections_per_edge)

    def _record_subscriber(self, subscriber: StateChannelSubscriber) -> None:
        self.connections += 1
        self._increment_count(self._active_subscribers, subscriber)
        self._increment_count(self._connections_by_key, subscriber.key_hash)
        self._increment_count(self._connections_by_lease, subscriber.lease_hash)
        self._increment_count(self._connections_by_route, subscriber.route_tag)
        if subscriber.edge_id is not None:
            self._increment_count(self._connections_by_edge, subscriber.edge_id)

    def _release_subscriber(self, subscriber: StateChannelSubscriber) -> bool:
        if self._active_subscribers.get(subscriber, 0) < 1:
            return False
        self.connections -= 1
        self._decrement_count(self._active_subscribers, subscriber)
        self._decrement_count(self._connections_by_key, subscriber.key_hash)
        self._decrement_count(self._connections_by_lease, subscriber.lease_hash)
        self._decrement_count(self._connections_by_route, subscriber.route_tag)
        if subscriber.edge_id is not None:
            self._decrement_count(self._connections_by_edge, subscriber.edge_id)
        return True

    def _new_channel(self, scope: tuple[str, str]) -> dict:
        state = {
            "sequence": 0,
            "generation": secrets.token_hex(16),
            "transportEpoch": 0,
            "records": deque(maxlen=self.config.state_sse_messages_per_channel),
            "snapshot": None,
            "snapshotBytes": 0,
            "snapshotWireBytes": 0,
            "retainedBytes": 0,
            "lastActivity": time.monotonic(),
            "authorities": 0,
            "clients": 0,
        }
        state["retainedBytes"] = _retained_size(state) + _retained_size(scope)
        return state

    def _measure(self) -> None:
        self.metrics.gauge("state_sse_retained_bytes", self.retained_bytes)
        self.metrics.gauge("state_sse_channels", len(self.channels))

    def _notify_scope(self, scope: tuple[str, str]) -> None:
        """Wake only this scope's polls while holding the shared commit lock."""
        waiting = self._wait_scopes.get(scope)
        if waiting is not None:
            waiting[0].notify_all()

    async def publish(self, route_tag: str, channel_id: str, message: dict, sender: str, *, authorize=None) -> dict:
        return (await self._publish_messages(route_tag, channel_id, [message], sender, authorize=authorize))[0]

    async def publish_batch(self, route_tag: str, channel_id: str, messages: list[dict], sender: str, *, authorize=None) -> list[dict]:
        envelope = {"format": STATE_CHANNEL_PUBLICATION_BATCH_FORMAT, "messages": messages}
        if not valid_publication_batch(envelope, channel_id, self.config):
            raise ValueError("State Channel publication batch is invalid")
        if len(canonical_json_bytes(envelope)) > publication_batch_limits(self.config)[1]:
            raise StateChannelPayloadTooLarge("State Channel publication batch exceeds its byte limit")
        return await self._publish_messages(route_tag, channel_id, messages, sender, authorize=authorize, batch=True)

    async def _publish_messages(self, route_tag, channel_id, messages, sender, *, authorize, batch=False):
        scope = (route_tag, channel_id)
        waiting_since = time.perf_counter()
        async with self.condition:
            self.metrics.observe("state_sse_commit_lock_wait_seconds", time.perf_counter() - waiting_since)
            with self.metrics.measure("state_sse_commit_seconds"):
                current_state = self.channels.get(scope)
                state = current_state if current_state is not None else self._new_channel(scope)
                if current_state is None and len(self.channels) >= self.config.state_sse_max_channels:
                    self.metrics.increment("state_sse_capacity_rejections")
                    raise OverflowError("State Channel capacity reached")
                # The shadow shares only immutable retained records/snapshots. All
                # batch replacements, ring allocations and response copies precede
                # authorization; a rejected suffix cannot publish a valid prefix.
                staged = dict(state)
                if batch:
                    staged["records"] = deque(state["records"], maxlen=state["records"].maxlen)
                retained = self.retained_bytes + (state["retainedBytes"] if current_state is None else 0)
                results = []
                for message in messages:
                    result, retained, stored_record = self._prepare_publication(staged, message, sender, retained, append=batch)
                    results.append(result)
                if authorize is not None:
                    with self.metrics.measure("state_sse_commit_authorize_seconds"):
                        authorize()  # One fenced proof/nonce for the entire exact envelope.
                if not batch:
                    # Preserve constant-time single-message append without walking
                    # the retained ring; its validation uses the same preparation.
                    state["records"].append(stored_record)
                state.update(staged)
                self.channels[scope] = state
                self.retained_bytes = retained
                self.metrics.increment("state_sse_messages", len(results))
                if batch:
                    self.metrics.increment("state_sse_publication_batches")
                    self.metrics.increment("state_sse_publication_batch_messages", len(results))
                elif messages[0]["kind"] in {"projection", "receipt"}:
                    self.metrics.increment("state_sse_publication_single_messages")
                self._measure()
                self._notify_scope(scope)
                return results

    def _prepare_publication(self, state, message, sender, retained, *, append):
        record = {"id": state["sequence"] + 1, "event": message["kind"],
                  "payload": json.dumps(message, separators=(",", ":"), ensure_ascii=True,
                                        allow_nan=False).encode("utf-8"),
                  "clientId": message.get("clientId"), "sender": sender}
        snapshot = state["snapshot"]
        if message["kind"] == "projection":
            projection_kind = message.get("projectionKind")
            if projection_kind == "snapshot":
                projection = deepcopy(message.get("data"))
            elif projection_kind == "merge-patch":
                projection = _merge_patch(snapshot.get("data") if snapshot else {}, message.get("data"))
            else:
                projection = snapshot.get("data") if snapshot else None
            if projection_kind in {"snapshot", "merge-patch"} or snapshot is not None:
                snapshot = {**deepcopy(message), "projectionKind": "snapshot", "data": projection}
        # Snapshot reads return copies; only projection replacement changes this owned object.
        if snapshot is state["snapshot"]:
            snapshot_bytes, snapshot_wire_bytes = state["snapshotBytes"], state["snapshotWireBytes"]
        else:
            snapshot_bytes = _retained_size(snapshot) if snapshot is not None else 0
            snapshot_wire_bytes = (len(canonical_json_bytes(snapshot)) if snapshot is not None
                                   and snapshot_bytes <= self.config.state_sse_max_snapshot_bytes else 0)
        if (snapshot_bytes > self.config.state_sse_max_snapshot_bytes
                or snapshot_wire_bytes > self.config.state_sse_max_snapshot_bytes):
            self.metrics.increment("state_sse_snapshot_size_rejections")
            raise StateChannelPayloadTooLarge("State Channel snapshot exceeds its retained or serialized size limit")
        record_bytes = _retained_size(record) + sys.getsizeof((None, 0)) + sys.getsizeof(0) + 16
        evicted_bytes = state["records"][0][1] if len(state["records"]) == state["records"].maxlen else 0
        size_metadata_delta = (sys.getsizeof(snapshot_bytes) - sys.getsizeof(state["snapshotBytes"])
                               + sys.getsizeof(snapshot_wire_bytes) - sys.getsizeof(state["snapshotWireBytes"]))
        delta = record_bytes - evicted_bytes + snapshot_bytes - state["snapshotBytes"] + size_metadata_delta
        if retained + delta > self.config.state_sse_max_retained_bytes:
            self.metrics.increment("state_sse_capacity_rejections")
            raise OverflowError("State Channel retained capacity reached")
        result = {"id": record["id"], "event": record["event"],
                  "message": deepcopy(message), "sender": sender}
        stored_record = (record, record_bytes)
        if append:
            state["records"].append(stored_record)
        state.update(sequence=record["id"], snapshot=snapshot, snapshotBytes=snapshot_bytes,
                     snapshotWireBytes=snapshot_wire_bytes, lastActivity=time.monotonic(),
                     retainedBytes=state["retainedBytes"] + delta)
        return result, retained + delta, stored_record

    def _batch(self, state: dict, after: int, role: str, client_id: str,
               generation: str | None, initial: bool) -> dict:
        with self.metrics.measure("state_sse_replay_select_seconds"):
            reason = None
            if generation is not None and generation != state["generation"]:
                reason = "generation-changed"
            elif after > state["sequence"]:
                reason = "cursor-ahead"
            elif after and state["records"] and after < state["records"][0][0]["id"] - 1:
                reason = "replay-gap"
            control = None
            if reason or initial:
                control = {"format": STATE_CHANNEL_CONTROL_FORMAT, "kind": "reset" if reason else "ready",
                           "generation": state["generation"], "reason": reason or "initial"}
            if reason:
                after = 0
            # Initial and reset controls are still delivered at the current cursor.
            if after == state["sequence"]:
                return {"records": [], "cursor": after, "generation": state["generation"], "control": control}
            records = []
            total = 0
            cursor = after
            for record, size in state["records"]:
                if record["id"] <= after:
                    continue
                eligible = record["sender"] != client_id
                eligible = eligible and (record["event"] == "intent" if role == "authority" else record["event"] in {"projection", "receipt"})
                eligible = eligible and not (role == "client" and record["event"] == "receipt" and record["clientId"] != client_id)
                if eligible:
                    if records and (len(records) >= self.config.state_sse_replay_batch_messages or total + size > self.config.state_sse_replay_batch_bytes):
                        break
                    # Immutable retained JSON avoids nested Python objects per
                    # history entry and gives every caller an isolated decode.
                    records.append({"id": record["id"], "event": record["event"],
                                    "message": json.loads(record["payload"]), "sender": record["sender"]})
                    total += size
                cursor = record["id"]
            return {"records": records, "cursor": cursor, "generation": state["generation"], "control": control}

    async def wait_after(self, route_tag: str, channel_id: str, after: int, role: str,
                         client_id: str, generation: str | None = None, *, initial: bool = False) -> dict:
        async with self.condition:
            scope = (route_tag, channel_id)
            state = self.channels.get(scope)
            if state is not None:
                batch = self._batch(state, after, role, client_id, generation, initial)
                if batch["records"] or batch["control"] or batch["cursor"] != after:
                    return batch
            if self._pending_waits >= self.config.state_sse_max_connections:
                self.metrics.increment("state_sse_wait_capacity_rejections")
                raise RelayLeaseError("state-stream-wait-capacity", 503, retry_after_seconds=1)
            waiting = self._wait_scopes.get(scope)
            condition, count = waiting if waiting is not None else (asyncio.Condition(self._commit_lock), 0)
            self._wait_scopes[scope] = (condition, count + 1)
            self._pending_waits += 1
            try:
                await asyncio.wait_for(condition.wait(), timeout=self.config.state_sse_heartbeat_seconds)
            except asyncio.TimeoutError:
                pass
            finally:
                # Condition.wait reacquires the commit lock before returning or
                # propagating cancellation, so no other poll can race cleanup.
                _, count = self._wait_scopes[scope]
                if count == 1:
                    del self._wait_scopes[scope]
                else:
                    self._wait_scopes[scope] = (condition, count - 1)
                self._pending_waits -= 1
            state = self.channels.get(scope)
            if state is not None:
                return self._batch(state, after, role, client_id, generation, initial)
            return {"records": [], "cursor": after, "generation": generation, "control": None}

    async def snapshot(self, route_tag: str, channel_id: str) -> dict | None:
        async with self.condition:
            state = self.channels.get((route_tag, channel_id))
            return deepcopy(state["snapshot"]) if state and state["snapshot"] is not None else None

    async def fence(self, route_tag: str, channel_id: str, epoch: int) -> None:
        """A new common relay grant invalidates retained state from an older owner."""
        async with self.condition:
            scope = (route_tag, channel_id)
            state = self.channels.get(scope)
            if state is not None and state.get("transportEpoch", 0) > epoch:
                raise ValueError("State Channel relay grant was superseded")
            if state is not None and state.get("transportEpoch", 0) == epoch:
                return
            replacement = self._new_channel(scope)
            replacement["transportEpoch"] = epoch
            if state is None:
                await self._prune_locked()
                if len(self.channels) >= self.config.state_sse_max_channels:
                    raise OverflowError("State Channel capacity reached")
            else:
                replacement["authorities"] = state["authorities"]
                replacement["clients"] = state["clients"]
            delta = replacement["retainedBytes"] - (state["retainedBytes"] if state else 0)
            if self.retained_bytes + delta > self.config.state_sse_max_retained_bytes:
                raise OverflowError("State Channel retained memory capacity reached")
            self.channels[scope] = replacement
            self.retained_bytes += delta
            self._measure()
            self._notify_scope(scope)

    async def enter(self, subscriber: StateChannelSubscriber) -> bool:
        async with self.condition:
            if not self._subscriber_capacity_available(subscriber):
                self.metrics.increment("state_sse_capacity_rejections")
                return False
            scope = (subscriber.route_tag, subscriber.channel_id)
            state = self.channels.get(scope)
            if state is None:
                await self._prune_locked()
                if len(self.channels) >= self.config.state_sse_max_channels:
                    return False
                state = self._new_channel(scope)
                if self.retained_bytes + state["retainedBytes"] > self.config.state_sse_max_retained_bytes:
                    self.metrics.increment("state_sse_capacity_rejections")
                    return False
                self.channels[scope] = state
                self.retained_bytes += state["retainedBytes"]
                self._measure()
            self._record_subscriber(subscriber)
            state["authorities" if subscriber.role == "authority" else "clients"] += 1
            state["lastActivity"] = time.monotonic()
            self.metrics.gauge("state_sse_connections", self.connections)
            return True

    async def leave(self, subscriber: StateChannelSubscriber) -> None:
        async with self.condition:
            if not self._release_subscriber(subscriber):
                return
            state = self.channels.get((subscriber.route_tag, subscriber.channel_id))
            if state is not None:
                key = "authorities" if subscriber.role == "authority" else "clients"
                state[key] = max(0, state[key] - 1)
                state["lastActivity"] = time.monotonic()
            self.metrics.gauge("state_sse_connections", self.connections)

    async def has_authority(self, route_tag: str, channel_id: str) -> bool:
        async with self.condition:
            return self.channels.get((route_tag, channel_id), {}).get("authorities", 0) > 0

    async def prune(self) -> int:
        async with self.condition:
            return await self._prune_locked()

    async def _prune_locked(self) -> int:
        now = time.monotonic()
        removed = 0
        for scope, state in list(self.channels.items()):
            if state["authorities"] == 0 and state["clients"] == 0 and now - state["lastActivity"] > self.config.state_sse_channel_idle_seconds:
                self.retained_bytes -= state["retainedBytes"]
                del self.channels[scope]
                removed += 1
        if removed:
            self._measure()
        return removed


def create_state_channel_router(
    hub: Hub,
    config: Config,
    trust: NodeTrust,
    metrics: Metrics,
    broker: StateChannelBroker,
    federation=None,
) -> APIRouter:
    router = APIRouter()
    lease_limiter = AdmissionLimiter(
        per_client_burst=config.state_sse_rate_burst,
        per_client_refill=config.state_sse_rate_per_second,
        global_burst=config.state_sse_rate_burst * 32,
        global_refill=config.state_sse_rate_per_second * 32,
    )
    publish_limiter = AdmissionLimiter(
        per_client_burst=config.state_sse_rate_burst * 8,
        per_client_refill=config.state_sse_rate_per_second * 8,
        global_burst=config.state_sse_rate_burst * 256,
        global_refill=config.state_sse_rate_per_second * 256,
    )

    def client_key(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def require_enabled() -> None:
        if not config.advertise_v3 or not config.state_sse_enabled:
            raise HTTPException(status_code=404, detail="State Channel SSE is not advertised")

    def claims_for(token: str | None, channel_id: str, role: str | None = None) -> tuple[dict, dict]:
        lease = _token_decode(token or "")
        if not lease or not trust.verify_state_channel_lease(lease, channel_id=channel_id, required_role=role):
            raise HTTPException(status_code=401, detail="State Channel lease is invalid or expired")
        claims = lease["payload"]
        if not hub.has_v3_key_hash_on_route(claims["keyHash"], claims["routeTag"]):
            raise HTTPException(status_code=401, detail="State Channel route membership is no longer active")
        return lease, claims

    def bearer(request: Request) -> str | None:
        value = request.headers.get("authorization", "")
        return value[7:].strip() if value.lower().startswith("bearer ") else None

    def owner_for(request: Request):
        value = request.headers.get("x-particle-state-owner") or request.query_params.get("ownerGrant", "")
        owner = _token_decode(value)
        if owner is None:
            raise HTTPException(status_code=401, detail="State Channel owner grant is required")
        return owner

    async def relay(operation, lease, owner, **values):
        try:
            return await federation.call(operation, lease, owner, **values)
        except RelayLeaseError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.code,
                                headers={"Retry-After": "1"} if exc.status == 503 else None) from exc

    @router.post("/v3/state-channels/lease")
    async def issue_lease(request: Request):
        require_enabled()
        if not lease_limiter.allow(client_key(request)):
            metrics.increment("state_sse_lease_rate_rejections")
            raise HTTPException(status_code=429, detail="State Channel lease rate exceeded", headers={"Retry-After": "1"})
        body = await _bounded_json_request(request, min(config.max_frame_bytes, 64 * 1024))
        federated = federation is not None and federation.enabled
        allowed_body = {"grant", "request", "signatureHex"}
        if federated and "authorityProof" in body:
            allowed_body.add("authorityProof")
        if set(body) != allowed_body or not isinstance(body.get("request"), dict):
            raise HTTPException(status_code=400, detail="State Channel lease request fields are invalid")
        lease_request = body["request"]
        expected = {"format", "publicKeyHex", "routeTag", "channelId", "role", "nonce", "issuedAt"}
        if federated and lease_request.get("role") == "authority":
            expected |= {"authorityProofHash", "ownerNodeId", "ownerInstanceId"}
        if set(lease_request) != expected:
            raise HTTPException(status_code=400, detail="State Channel signed request fields are invalid")
        public_key_hex = lease_request.get("publicKeyHex")
        route_tag = lease_request.get("routeTag")
        channel_id = lease_request.get("channelId")
        role = lease_request.get("role")
        nonce = lease_request.get("nonce")
        issued_at = lease_request.get("issuedAt")
        if (
            lease_request.get("format") != LEASE_REQUEST_FORMAT
            or not isinstance(public_key_hex, str) or len(public_key_hex) != 130
            or not isinstance(route_tag, str) or not ROUTE_TAG.fullmatch(route_tag)
            or not isinstance(channel_id, str) or not CHANNEL_ID.fullmatch(channel_id)
            or not isinstance(role, str) or role not in {"authority", "client"}
            or not isinstance(nonce, str) or not 16 <= len(nonce.encode("utf-8")) <= 128
            or not isinstance(issued_at, int) or isinstance(issued_at, bool) or abs(int(time.time()) - issued_at) > 30
        ):
            raise HTTPException(status_code=400, detail="State Channel lease request is invalid")
        try:
            signature = bytes.fromhex(body.get("signatureHex", ""))
            public_key = bytes.fromhex(public_key_hex)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="State Channel lease signature is malformed") from exc
        if not trust.verify_admission_v3(body.get("grant"), public_key_hex, "state-channel-sse"):
            raise HTTPException(status_code=401, detail="State Channel admission is invalid")
        key_hash = hashlib.sha256(public_key).hexdigest()
        if not hub.has_v3_key_hash_on_route(key_hash, route_tag):
            raise HTTPException(status_code=403, detail="A proven V3 route attachment is required")
        if len(signature) != 64 or not verify_signature(public_key, canonical_json_bytes(lease_request), signature):
            raise HTTPException(status_code=401, detail="State Channel lease proof failed")
        dedupe_key = "state-lease:" + hashlib.sha256(canonical_json_bytes(lease_request)).hexdigest()
        if not hub.check_and_mark_seen(dedupe_key, config.dedupe_window_seconds):
            raise HTTPException(status_code=409, detail="State Channel lease request was replayed")
        owner = None
        if federated:
            try:
                owner = await federation.lease_owner(body)
            except RelayLeaseError as exc:
                headers = {"Retry-After": str(exc.retry_after_seconds)} if exc.retry_after_seconds else None
                raise HTTPException(status_code=exc.status, detail=exc.code, headers=headers) from exc
        lease = trust.issue_state_channel_lease(public_key_hex, route_tag, channel_id, role)
        metrics.increment("state_sse_leases_issued")
        batch_capability = {}
        if role == "authority" and owner and owner["grant"]["payload"]["ownerNodeId"] == config.node_id:
            maximum, maximum_bytes = publication_batch_limits(config)
            batch_capability = {"publicationBatchVersion": 1, "publicationBatchMaxMessages": maximum,
                                "publicationBatchMaxBytes": maximum_bytes}
        return {
            "token": _token_encode(lease),
            "baseUrl": config.public_state_sse_url.rstrip("/"),
            "role": role,
            "channelId": channel_id,
            "expiresAt": min(lease["payload"]["expiresAt"], (owner["grant"]["payload"]["expiresAt"] // 1000)
                             - config.state_sse_relay_clock_skew_seconds) if owner else lease["payload"]["expiresAt"],
            "messageVersions": list(STATE_CHANNEL_MESSAGE_VERSIONS),
            "resumeVersion": 1,
            **({"federationVersion": 1, "ownerGrant": owner} if owner else {}),
            **batch_capability,
        }

    @router.get(f"{STATE_CHANNEL_BASE}/{{channel_id:path}}/events")
    async def events(channel_id: str, request: Request, token: str, clientId: str, after: int = 0,
                     generation: str | None = None, resumeVersion: int = 0):
        require_enabled()
        if not CHANNEL_ID.fullmatch(channel_id) or not 1 <= len(clientId.encode("utf-8")) <= MAX_CLIENT_ID_BYTES:
            raise HTTPException(status_code=400, detail="State Channel event parameters are invalid")
        lease, claims = claims_for(token, channel_id)
        role = claims["role"]
        route_tag = claims["routeTag"]
        if resumeVersion not in {0, 1} or (generation is not None and not GENERATION_ID.fullmatch(generation)):
            raise HTTPException(status_code=400, detail="State Channel resume parameters are invalid")
        last_event = request.headers.get("last-event-id")
        if last_event:
            try:
                after = max(after, int(last_event))
            except ValueError:
                pass
        after = max(0, after)
        owner = owner_for(request) if federation is not None and federation.enabled else None
        subscriber = StateChannelSubscriber.from_lease(lease) if owner is None else None
        remote_stream = await relay("stream.open", lease, owner, clientId=clientId) if owner else None
        if subscriber is not None and not await broker.enter(subscriber):
            raise HTTPException(status_code=503, detail="State Channel subscriber capacity reached", headers={"Retry-After": "1"})

        async def stream():
            cursor = after
            stream_generation = generation
            initial = True
            try:
                yield b"retry: 1500\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    if not trust.verify_state_channel_lease(lease, channel_id=channel_id, required_role=role):
                        break
                    if not hub.has_v3_key_hash_on_route(claims["keyHash"], claims["routeTag"]):
                        break
                    try:
                        batch = (await relay("stream.poll", lease, owner, streamId=remote_stream["streamId"],
                                             after=cursor, generation=stream_generation, initial=initial)
                                 if owner else await broker.wait_after(route_tag, channel_id, cursor, role, clientId,
                                                                     stream_generation, initial=initial))
                    except (HTTPException, RelayLeaseError):
                        break
                    initial = False
                    stream_generation = batch["generation"]
                    cursor = batch["cursor"]
                    if resumeVersion == 1 and batch["control"] is not None:
                        control = json.dumps(batch["control"], separators=(",", ":"))
                        yield f"event: state-channel-control\ndata: {control}\n\n".encode("utf-8")
                    records = batch["records"]
                    if not records:
                        yield b": heartbeat\n\n"
                        continue
                    for record in records:
                        with metrics.measure("state_sse_stream_encode_seconds"):
                            payload = json.dumps(record["message"], separators=(",", ":"), ensure_ascii=True)
                            wire = f"id: {record['id']}\nevent: {record['event']}\ndata: {payload}\n\n".encode("utf-8")
                        yield wire
            finally:
                if owner:
                    try:
                        await federation.mesh.rpc.call(owner["grant"]["payload"]["ownerNodeId"], "stream.close", remote_stream)
                    except RelayLeaseError:
                        pass  # The owner also expires abandoned subscriptions at the grant deadline.
                else:
                    await broker.leave(subscriber)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={
            "Cache-Control": "no-store, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
            "X-Particle-State-Transport": "sse-v1",
            "X-Particle-State-Message-Versions": ",".join(
                str(version) for version in STATE_CHANNEL_MESSAGE_VERSIONS
            ),
        })

    @router.get(f"{STATE_CHANNEL_BASE}/{{channel_id:path}}/snapshot")
    async def snapshot(channel_id: str, request: Request):
        require_enabled()
        if not CHANNEL_ID.fullmatch(channel_id):
            raise HTTPException(status_code=400, detail="State Channel id is invalid")
        lease, claims = claims_for(bearer(request) or request.query_params.get("token"), channel_id)
        message = (await relay("snapshot", lease, owner_for(request)) if federation is not None and federation.enabled
                   else await broker.snapshot(claims["routeTag"], channel_id))
        if message is None:
            raise HTTPException(status_code=404, detail="State Channel has no snapshot")
        return {"ok": True, "message": message}

    async def publish(request: Request, channel_id: str, expected_role: str, expected_kinds: set[str]):
        # Static names keep cardinality bounded. Body time includes awaiting the
        # complete request stream; relay time includes the original awaited ACK.
        auth_metric, body_metric, validation_metric, relay_metric = (
            ("state_sse_http_intent_auth_seconds", "state_sse_http_intent_body_seconds",
             "state_sse_http_intent_validate_seconds", "state_sse_http_intent_relay_seconds")
            if expected_role == "client" else
            ("state_sse_http_publication_auth_seconds", "state_sse_http_publication_body_seconds",
             "state_sse_http_publication_validate_seconds", "state_sse_http_publication_relay_seconds"))
        with metrics.measure(auth_metric):
            require_enabled()
            if not CHANNEL_ID.fullmatch(channel_id):
                raise HTTPException(status_code=400, detail="State Channel id is invalid")
            lease, claims = claims_for(bearer(request), channel_id, expected_role)
            if not publish_limiter.allow(client_key(request)):
                metrics.increment("state_sse_publish_rate_rejections")
                raise HTTPException(status_code=429, detail="State Channel publish rate exceeded", headers={"Retry-After": "1"})
        with metrics.measure(body_metric):
            message, message_raw = await _bounded_json_request(request, config.state_sse_max_message_bytes, return_raw=True)
        with metrics.measure(validation_metric):
            if not _valid_message(message, channel_id, expected_kinds):
                raise HTTPException(status_code=400, detail="State Channel message is invalid")
            sender = request.headers.get("x-particle-state-client", "")
            if not 1 <= len(sender.encode("utf-8")) <= MAX_CLIENT_ID_BYTES:
                raise HTTPException(status_code=400, detail="State Channel sender is invalid")
            federated = federation is not None and federation.enabled
            if expected_role == "client":
                if message.get("clientId") != sender:
                    raise HTTPException(status_code=403, detail="State Channel intent sender does not match its lease")
                if not federated and not await broker.has_authority(claims["routeTag"], channel_id):
                    raise HTTPException(status_code=409, detail="State Channel has no connected authority")
        try:
            with metrics.measure(relay_metric):
                record = (await relay("publish", lease, owner_for(request), message=message, sender=sender,
                                      messageWire=message_raw.decode("utf-8"),
                                      publicationProof=_token_decode(request.headers.get("x-particle-state-publication", "")))
                          if federated else await broker.publish(claims["routeTag"], channel_id, message, sender))
        except StateChannelPayloadTooLarge as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except OverflowError as exc:
            raise HTTPException(status_code=503, detail=str(exc), headers={"Retry-After": "1"}) from exc
        return {
            "ok": True,
            "accepted": True,
            "brokerSequence": record["id"],
            "leaseRole": claims["role"],
            "messageVersion": message["version"],
        }

    @router.post(f"{STATE_CHANNEL_BASE}/{{channel_id:path}}/intents", status_code=202)
    async def intents(channel_id: str, request: Request):
        with metrics.measure("state_sse_http_intent_seconds"):
            return await publish(request, channel_id, "client", {"intent"})

    @router.post(f"{STATE_CHANNEL_BASE}/{{channel_id:path}}/messages", status_code=202)
    async def messages(channel_id: str, request: Request):
        with metrics.measure("state_sse_http_publication_seconds"):
            return await publish(request, channel_id, "authority", {"projection", "receipt"})

    @router.post(f"{STATE_CHANNEL_BASE}/{{channel_id:path}}/messages/batch", status_code=202)
    async def publication_batch(channel_id: str, request: Request):
        with metrics.measure("state_sse_http_batch_seconds"):
            with metrics.measure("state_sse_http_batch_auth_seconds"):
                require_enabled()
                if not CHANNEL_ID.fullmatch(channel_id):
                    raise HTTPException(status_code=400, detail="State Channel id is invalid")
                lease, _ = claims_for(bearer(request), channel_id, "authority")
                if federation is None or not federation.enabled:
                    raise HTTPException(status_code=404, detail="State Channel publication batching is unavailable")
                owner = owner_for(request)
                signed_grant = owner.get("grant")
                owner_claims = signed_grant.get("payload") if isinstance(signed_grant, dict) else None
                if not isinstance(owner_claims, dict) or owner_claims.get("ownerNodeId") != config.node_id:
                    raise HTTPException(status_code=409, detail="State Channel publication batching requires a local owner")
                maximum, maximum_bytes = publication_batch_limits(config)
            with metrics.measure("state_sse_http_batch_body_seconds"):
                envelope, raw = await _bounded_json_request(
                    request, maximum_bytes, return_raw=True, max_depth=18, max_nodes=3 + 512 * maximum)
            with metrics.measure("state_sse_http_batch_validate_seconds"):
                if not valid_publication_batch(envelope, channel_id, config):
                    raise HTTPException(status_code=400, detail="State Channel publication batch is invalid")
                sender = request.headers.get("x-particle-state-client", "")
                if not 1 <= len(sender.encode("utf-8")) <= MAX_CLIENT_ID_BYTES:
                    raise HTTPException(status_code=400, detail="State Channel sender is invalid")
                # Charge every contained publication, preserving the single-message
                # admission rate. A refusal may consume rate tokens, never channel state.
                if not publish_limiter.allow(client_key(request), cost=len(envelope["messages"])):
                    metrics.increment("state_sse_publish_rate_rejections")
                    raise HTTPException(status_code=429, detail="State Channel publish rate exceeded", headers={"Retry-After": "1"})
            with metrics.measure("state_sse_http_batch_relay_seconds"):
                records = await relay("publish.batch", lease, owner, message=envelope, sender=sender,
                                      messageWire=raw.decode("utf-8"),
                                      publicationProof=_token_decode(request.headers.get("x-particle-state-publication", "")))
            return {"ok": True, "accepted": len(records),
                    "firstSequence": records[0]["id"], "lastSequence": records[-1]["id"]}

    return router
