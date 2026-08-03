# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Route-authorized, bounded SSE/HTTP transport for Particle State Channels."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import time
from collections import deque
from copy import deepcopy

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from .canonical import canonical_json_bytes
from .config import Config
from .hub import Hub
from .metrics import Metrics
from .session_crypto import verify_signature
from .trust import NodeTrust
from .v2 import AdmissionLimiter, _bounded_json_request


STATE_CHANNEL_BASE = "/_api/state-channels/v1"
CHANNEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
ROUTE_TAG = re.compile(r"^[0-9a-f]{64}$")
LEASE_REQUEST_FORMAT = "particle-state-channel-lease-request/1"
MAX_TOKEN_BYTES = 8192
MAX_CLIENT_ID_BYTES = 128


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
    if not isinstance(message, dict) or message.get("version") != 1:
        return False
    if message.get("kind") not in expected or message.get("channelId") != channel_id:
        return False
    if message["kind"] == "intent":
        return isinstance(message.get("id"), str) and bool(message["id"]) and isinstance(message.get("action"), str)
    if message["kind"] == "projection":
        return (
            message.get("projectionKind") in {"snapshot", "merge-patch", "event"}
            and isinstance(message.get("revision"), int) and not isinstance(message.get("revision"), bool)
            and isinstance(message.get("sequence"), int) and not isinstance(message.get("sequence"), bool)
        )
    return isinstance(message.get("intentId"), str) and message.get("status") in {"accepted", "rejected", "duplicate"}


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
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return None


class StateChannelBroker:
    """In-memory bounded replay/snapshot relay; it never becomes app authority."""

    def __init__(self, config: Config, metrics: Metrics):
        self.config = config
        self.metrics = metrics
        self.channels: dict[str, dict] = {}
        self.condition = asyncio.Condition()
        self.connections = 0

    def _new_channel(self) -> dict:
        return {
            "sequence": 0,
            "records": deque(maxlen=self.config.state_sse_messages_per_channel),
            "snapshot": None,
            "lastActivity": time.monotonic(),
            "authorities": 0,
            "clients": 0,
        }

    async def publish(self, channel_id: str, message: dict, sender: str) -> dict:
        async with self.condition:
            state = self.channels.get(channel_id)
            if state is None:
                await self._prune_locked()
                if len(self.channels) >= self.config.state_sse_max_channels:
                    raise OverflowError("state channel capacity reached")
                state = self._new_channel()
                self.channels[channel_id] = state
            state["sequence"] += 1
            state["lastActivity"] = time.monotonic()
            record = {
                "id": state["sequence"],
                "event": message["kind"],
                "message": deepcopy(message),
                "sender": sender,
            }
            state["records"].append(record)
            if message["kind"] == "projection":
                current = state.get("snapshot")
                projection_kind = message.get("projectionKind")
                if projection_kind == "snapshot":
                    projection = deepcopy(message.get("data"))
                elif projection_kind == "merge-patch":
                    projection = _merge_patch(current.get("data") if current else {}, message.get("data"))
                else:
                    projection = current.get("data") if current else None
                if projection is not None:
                    state["snapshot"] = {**deepcopy(message), "projectionKind": "snapshot", "data": projection}
            self.metrics.increment("state_sse_messages")
            self.metrics.gauge("state_sse_channels", len(self.channels))
            self.condition.notify_all()
            return deepcopy(record)

    def _eligible(self, state: dict, after: int, role: str, client_id: str) -> list[dict]:
        records = []
        for record in state["records"]:
            if record["id"] <= after or record["sender"] == client_id:
                continue
            message = record["message"]
            if role == "authority" and message.get("kind") != "intent":
                continue
            if role == "client" and message.get("kind") not in {"projection", "receipt"}:
                continue
            if role == "client" and message.get("kind") == "receipt" and message.get("clientId") != client_id:
                continue
            records.append(deepcopy(record))
        return records

    async def wait_after(self, channel_id: str, after: int, role: str, client_id: str) -> list[dict]:
        async with self.condition:
            state = self.channels.get(channel_id)
            if state:
                records = self._eligible(state, after, role, client_id)
                if records:
                    return records
            try:
                await asyncio.wait_for(self.condition.wait(), timeout=self.config.state_sse_heartbeat_seconds)
            except asyncio.TimeoutError:
                return []
            state = self.channels.get(channel_id)
            return self._eligible(state, after, role, client_id) if state else []

    async def snapshot(self, channel_id: str) -> dict | None:
        async with self.condition:
            state = self.channels.get(channel_id)
            return deepcopy(state.get("snapshot")) if state and state.get("snapshot") else None

    async def enter(self, channel_id: str, role: str) -> bool:
        async with self.condition:
            if self.connections >= self.config.state_sse_max_connections:
                return False
            state = self.channels.get(channel_id)
            if state is None:
                await self._prune_locked()
                if len(self.channels) >= self.config.state_sse_max_channels:
                    return False
                state = self._new_channel()
                self.channels[channel_id] = state
            self.connections += 1
            state["authorities" if role == "authority" else "clients"] += 1
            state["lastActivity"] = time.monotonic()
            self.metrics.gauge("state_sse_connections", self.connections)
            return True

    async def leave(self, channel_id: str, role: str) -> None:
        async with self.condition:
            state = self.channels.get(channel_id)
            self.connections = max(0, self.connections - 1)
            if state:
                key = "authorities" if role == "authority" else "clients"
                state[key] = max(0, state[key] - 1)
                state["lastActivity"] = time.monotonic()
            self.metrics.gauge("state_sse_connections", self.connections)

    async def has_authority(self, channel_id: str) -> bool:
        async with self.condition:
            return self.channels.get(channel_id, {}).get("authorities", 0) > 0

    async def prune(self) -> int:
        async with self.condition:
            return await self._prune_locked()

    async def _prune_locked(self) -> int:
        now = time.monotonic()
        removed = 0
        for channel_id, state in list(self.channels.items()):
            if (
                state["authorities"] == 0 and state["clients"] == 0
                and now - state["lastActivity"] > self.config.state_sse_channel_idle_seconds
            ):
                del self.channels[channel_id]
                removed += 1
        if removed:
            self.metrics.gauge("state_sse_channels", len(self.channels))
        return removed


def create_state_channel_router(
    hub: Hub,
    config: Config,
    trust: NodeTrust,
    metrics: Metrics,
    broker: StateChannelBroker,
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

    @router.post("/v3/state-channels/lease")
    async def issue_lease(request: Request):
        require_enabled()
        if not lease_limiter.allow(client_key(request)):
            metrics.increment("state_sse_lease_rate_rejections")
            raise HTTPException(status_code=429, detail="State Channel lease rate exceeded", headers={"Retry-After": "1"})
        body = await _bounded_json_request(request, min(config.max_frame_bytes, 64 * 1024))
        if set(body) != {"grant", "request", "signatureHex"} or not isinstance(body.get("request"), dict):
            raise HTTPException(status_code=400, detail="State Channel lease request fields are invalid")
        lease_request = body["request"]
        expected = {"format", "publicKeyHex", "routeTag", "channelId", "role", "nonce", "issuedAt"}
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
            or role not in {"authority", "client"}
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
        lease = trust.issue_state_channel_lease(public_key_hex, route_tag, channel_id, role)
        metrics.increment("state_sse_leases_issued")
        return {
            "token": _token_encode(lease),
            "baseUrl": config.public_state_sse_url.rstrip("/"),
            "role": role,
            "channelId": channel_id,
            "expiresAt": lease["payload"]["expiresAt"],
        }

    @router.get(f"{STATE_CHANNEL_BASE}/{{channel_id:path}}/events")
    async def events(channel_id: str, request: Request, token: str, clientId: str, after: int = 0):
        require_enabled()
        if not CHANNEL_ID.fullmatch(channel_id) or not 1 <= len(clientId.encode("utf-8")) <= MAX_CLIENT_ID_BYTES:
            raise HTTPException(status_code=400, detail="State Channel event parameters are invalid")
        lease, claims = claims_for(token, channel_id)
        role = claims["role"]
        last_event = request.headers.get("last-event-id")
        if last_event:
            try:
                after = max(after, int(last_event))
            except ValueError:
                pass
        after = max(0, after)
        if not await broker.enter(channel_id, role):
            raise HTTPException(status_code=503, detail="State Channel subscriber capacity reached", headers={"Retry-After": "1"})

        async def stream():
            cursor = after
            try:
                yield b"retry: 1500\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    if not trust.verify_state_channel_lease(lease, channel_id=channel_id, required_role=role):
                        break
                    if not hub.has_v3_key_hash_on_route(claims["keyHash"], claims["routeTag"]):
                        break
                    records = await broker.wait_after(channel_id, cursor, role, clientId)
                    if not records:
                        yield b": heartbeat\n\n"
                        continue
                    for record in records:
                        payload = json.dumps(record["message"], separators=(",", ":"), ensure_ascii=True)
                        cursor = max(cursor, record["id"])
                        yield f"id: {record['id']}\nevent: {record['event']}\ndata: {payload}\n\n".encode("utf-8")
            finally:
                await broker.leave(channel_id, role)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={
            "Cache-Control": "no-store, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
            "X-Particle-State-Transport": "sse-v1",
        })

    @router.get(f"{STATE_CHANNEL_BASE}/{{channel_id:path}}/snapshot")
    async def snapshot(channel_id: str, request: Request):
        require_enabled()
        if not CHANNEL_ID.fullmatch(channel_id):
            raise HTTPException(status_code=400, detail="State Channel id is invalid")
        claims_for(bearer(request) or request.query_params.get("token"), channel_id)
        message = await broker.snapshot(channel_id)
        if message is None:
            raise HTTPException(status_code=404, detail="State Channel has no snapshot")
        return {"ok": True, "message": message}

    async def publish(request: Request, channel_id: str, expected_role: str, expected_kinds: set[str]):
        require_enabled()
        if not CHANNEL_ID.fullmatch(channel_id):
            raise HTTPException(status_code=400, detail="State Channel id is invalid")
        _, claims = claims_for(bearer(request), channel_id, expected_role)
        if not publish_limiter.allow(client_key(request)):
            metrics.increment("state_sse_publish_rate_rejections")
            raise HTTPException(status_code=429, detail="State Channel publish rate exceeded", headers={"Retry-After": "1"})
        message = await _bounded_json_request(request, config.state_sse_max_message_bytes)
        if not _valid_message(message, channel_id, expected_kinds):
            raise HTTPException(status_code=400, detail="State Channel message is invalid")
        sender = request.headers.get("x-particle-state-client", "")
        if not 1 <= len(sender.encode("utf-8")) <= MAX_CLIENT_ID_BYTES:
            raise HTTPException(status_code=400, detail="State Channel sender is invalid")
        if expected_role == "client":
            if message.get("clientId") != sender:
                raise HTTPException(status_code=403, detail="State Channel intent sender does not match its lease")
            if not await broker.has_authority(channel_id):
                raise HTTPException(status_code=409, detail="State Channel has no connected authority")
        try:
            record = await broker.publish(channel_id, message, sender)
        except (OverflowError, ValueError) as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return {"ok": True, "accepted": True, "brokerSequence": record["id"], "leaseRole": claims["role"]}

    @router.post(f"{STATE_CHANNEL_BASE}/{{channel_id:path}}/intents", status_code=202)
    async def intents(channel_id: str, request: Request):
        return await publish(request, channel_id, "client", {"intent"})

    @router.post(f"{STATE_CHANNEL_BASE}/{{channel_id:path}}/messages", status_code=202)
    async def messages(channel_id: str, request: Request):
        return await publish(request, channel_id, "authority", {"projection", "receipt"})

    return router
