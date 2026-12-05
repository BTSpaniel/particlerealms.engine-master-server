# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
The relay's one route, ``/v3/streams``, and its handshake.

The handshake is three JSON text messages, then the socket carries binary
frames only (``frames.py``):

    client  HELLO      { grant, identityKeyHex, passportLineage, deviceGrant }
    relay   CHALLENGE  { challengeHex, nodeId }
    client  PROVE      { signatureHex }
    relay   READY      { passportId, allow, window, maxData, maxStreams, bytesLeftToday }

``grant`` is a V3 admission grant for ``identityKeyHex``, from
``POST /v3/admission`` as for the other V3 sockets, so admission's own limits
per address apply here too. The Passport lineage and the device grant are
checked in ``passport.py``. The signature is over ``passport.proof_message``.

Anything else, at any point, ends the socket: an ERROR message with a code
where there is one to give, then a close.
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import time

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
from app.v2 import AdmissionLimiter, _bounded_json_request

from settlement.contracts import SettlementError
from settlement.identity import fingerprint

from .frames import MAX_DATA, PROTOCOL, WINDOW, FrameError
from .passport import PassportRefused, verified_device_removal, verify_proof, verify_session_passport
from .relay import StreamRelay, StreamSession

ROUTE = "/v3/streams"
SEND_SECONDS = 20.0


def _origin_allowed(websocket: WebSocket, config) -> bool:
    origin = websocket.headers.get("origin")
    if not origin:
        return True                         # a native client sends none
    try:
        allowed = json.loads(config.allowed_origins_json)
    except json.JSONDecodeError:
        return False
    return origin in allowed


class _Refused(Exception):
    def __init__(self, code: str, close: int = 1008):
        super().__init__(code)
        self.code, self.close = code, close


async def _message(websocket: WebSocket, kind: str, fields: set, deadline: float) -> dict:
    """Read one handshake message of the given type, with exactly the given payload fields."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _Refused("handshake-timeout")
    try:
        event = await asyncio.wait_for(websocket.receive(), timeout=remaining)
    except asyncio.TimeoutError:
        raise _Refused("handshake-timeout") from None
    if event.get("type") == "websocket.disconnect":
        raise WebSocketDisconnect(code=event.get("code", 1000))
    text = event.get("text")
    if not isinstance(text, str):
        raise _Refused("text-frame-required", 1003)
    try:
        message = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        raise _Refused("bad-json") from None
    if (type(message) is not dict or set(message) != {"protocol", "type", "payload"} or message["protocol"] != PROTOCOL
            or message["type"] != kind or type(message["payload"]) is not dict or set(message["payload"]) != fields):
        raise _Refused("bad-message")
    return message["payload"]


def create_stream_router(relay: StreamRelay, config, trust) -> APIRouter:
    router = APIRouter()
    removals = AdmissionLimiter(16, 1, 32, 4)

    @router.post(ROUTE)
    async def revoke(request: Request):
        if not removals.allow(request.client.host if request.client else "unknown"):
            raise HTTPException(429, "revocation-rate-limit")
        try:
            body = await asyncio.wait_for(_bounded_json_request(request, min(65536, config.max_frame_bytes)), 10)
            if type(body) is not dict or set(body) != {"passportLineage", "deviceGrant", "revocation"}:
                raise HTTPException(400, "revocation-fields-invalid")
            key = verified_device_removal(body["passportLineage"], body["deviceGrant"], body["revocation"],
                                          relay.policy.required_scope, time.time_ns() // 1_000_000)
            relay.usage.record_removal(*key)
        except TimeoutError:
            raise HTTPException(408, "revocation-request-timeout") from None
        except SettlementError as error:
            raise HTTPException(400, error.code) from None
        except (TypeError, KeyError, ValueError, RecursionError):
            raise HTTPException(400, "revocation-invalid") from None
        except (sqlite3.Error, RuntimeError):
            raise HTTPException(503, "revocation-storage-unavailable") from None
        return {"revocationId": body["revocation"]["revocationId"], "committed": True}

    @router.websocket(ROUTE)
    async def streams(websocket: WebSocket):
        if not _origin_allowed(websocket, config):
            relay.count_metric("stream_origin_rejections")
            await websocket.close(code=1008, reason="origin not allowed")
            return
        await websocket.accept()
        lock = asyncio.Lock()

        async def send_text(kind: str, payload: dict) -> None:
            async with lock:
                await asyncio.wait_for(websocket.send_json({"protocol": PROTOCOL, "type": kind, "payload": payload}), SEND_SECONDS)

        async def send_frame(frame: bytes) -> None:
            async with lock:
                await asyncio.wait_for(websocket.send_bytes(frame), SEND_SECONDS)

        session, passport = None, None
        try:
            deadline = time.monotonic() + config.proof_deadline_seconds
            hello = await _message(websocket, "HELLO", {"grant", "identityKeyHex", "passportLineage", "deviceGrant"}, deadline)
            device_key = hello["identityKeyHex"]
            try:
                fingerprint(device_key)
            except SettlementError:
                raise _Refused("bad-key") from None
            if not trust.verify_admission_v3(hello["grant"], device_key, "opaque-rendezvous"):
                relay.count_metric("stream_admission_rejections")
                raise _Refused("bad-grant")
            try:
                passport = verify_session_passport(hello["passportLineage"], hello["deviceGrant"], device_key,
                                                   relay.policy.required_scope, time.time_ns() // 1_000_000)
            except PassportRefused as refused:
                relay.count_metric("stream_passport_rejections")
                passport = None
                raise _Refused(refused.code) from None
            challenge = os.urandom(32)
            await send_text("CHALLENGE", {"challengeHex": challenge.hex(), "nodeId": config.node_id})
            prove = await _message(websocket, "PROVE", {"signatureHex"}, deadline)
            if not verify_proof(device_key, prove["signatureHex"], config.node_id, challenge):
                relay.count_metric("stream_proof_failures")
                passport = None
                raise _Refused("prove-failed")
            address = websocket.client.host if websocket.client else "unknown"
            try:
                removed = relay.usage.device_removed(passport, hello["deviceGrant"])
            except sqlite3.Error:
                raise _Refused("revocation-storage-unavailable", 1013) from None
            if removed:
                relay.count_metric("stream_revoked_device_rejections")
                raise _Refused("device-revoked")
            if not relay.admit(passport):
                passport = None
                raise _Refused("capacity", 1013)
            session = StreamSession(relay, send_frame, passport, address)
            relay.count_metric("stream_sessions_opened")
            await send_text("READY", {
                "passportId": passport, "allow": relay.policy.listed(), "window": WINDOW, "maxData": MAX_DATA,
                "maxStreams": relay.policy.limits["streamsPerSession"], "bytesLeftToday": max(0, relay.left(passport, address)),
            })
            while True:
                event = await websocket.receive()
                if event.get("type") == "websocket.disconnect":
                    break
                frame = event.get("bytes")
                if not isinstance(frame, (bytes, bytearray)):
                    raise _Refused("binary-frame-required", 1003)
                await session.frame(bytes(frame))
        except _Refused as refused:
            try:
                await send_text("ERROR", {"code": refused.code})
                await websocket.close(code=refused.close, reason=refused.code[:100])
            except Exception:
                pass
        except FrameError as error:
            relay.count_metric("stream_protocol_errors")
            try:
                await websocket.close(code=1008, reason=str(error)[:100])
            except Exception:
                pass
        except (WebSocketDisconnect, asyncio.TimeoutError, RuntimeError):
            pass
        finally:
            if session is not None:
                try:
                    await session.close()
                finally:
                    relay.release(passport)
                    relay.count_metric("stream_sessions_closed")

    return router
