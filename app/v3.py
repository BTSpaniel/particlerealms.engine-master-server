# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Additive V3 admission, opaque rendezvous, TURN, and bounded Atlas HTTP surface."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import time

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

from .canonical import canonical_json_bytes
from .config import Config
from .health import readiness_reasons, relay_startup_remaining
from .hub import Hub
from .metrics import Metrics, V3_HANDLER_COUNTERS
from .protocol import PROTOCOL_VERSIONS, ProtocolError, validate_v3_message
from .rate_limits import TokenBucket
from .session_crypto import generate_challenge, verify_signature
from .strict_json import StrictJsonError, loads_strict
from .trust import NodeTrust
from .turn import TurnCredentialIssuer
from .v2 import AdmissionLimiter, _bounded_json_request, _is_p256_point, _origin_allowed, create_turn_limiter
from .v3_atlas import AtlasValidationError, V3AtlasStore
from .ws_io import receive_text_frame, send_json_frame


def create_v3_router(
    hub: Hub,
    config: Config,
    trust: NodeTrust,
    metrics: Metrics,
    node_mesh,
    atlas: V3AtlasStore,
    turn_issuer: TurnCredentialIssuer | None = None,
    turn_limiter: AdmissionLimiter | None = None,
    federation=None,
) -> APIRouter:
    router = APIRouter()
    turn_issuer = turn_issuer or TurnCredentialIssuer(config)
    turn_limiter = turn_limiter or create_turn_limiter(config)
    admission_limiter = AdmissionLimiter(
        per_client_burst=config.admission_rate_burst,
        per_client_refill=config.admission_rate_per_second,
        global_burst=config.admission_global_burst,
        global_refill=config.admission_global_per_second,
    )
    # Fixed-cardinality diagnostics expose the actual policy without changing
    # either bucket. Recreating a router must never reset observed rejections.
    metrics.increment("v3_admission_rate_rejections", 0)
    for _, name in V3_HANDLER_COUNTERS:
        metrics.increment(name, 0)
    for name, value in (
        ("per_client_burst", config.admission_rate_burst),
        ("per_client_refill_per_second", config.admission_rate_per_second),
        ("global_burst", config.admission_global_burst),
        ("global_refill_per_second", config.admission_global_per_second),
    ):
        metrics.gauge("v3_admission_rate_limit_" + name, value)
    admission_crypto_slots = asyncio.Semaphore(max(1, config.admission_crypto_concurrency))
    atlas_limiter = AdmissionLimiter(
        per_client_burst=config.v3_atlas_rate_burst,
        per_client_refill=config.v3_atlas_rate_per_second,
        global_burst=max(config.v3_atlas_rate_burst, config.v3_atlas_rate_burst * 8),
        global_refill=max(config.v3_atlas_rate_per_second, config.v3_atlas_rate_per_second * 8),
    )
    rendezvous_global_limiter = TokenBucket(
        config.signal_global_burst, config.signal_global_per_second,
    )

    def require_v3() -> None:
        if not config.advertise_v3:
            raise HTTPException(status_code=404, detail="V3 is not advertised")

    def require_atlas() -> None:
        require_v3()
        if not config.v3_atlas_enabled:
            raise HTTPException(status_code=404, detail="V3 Atlas is not advertised")

    @router.get("/v3/status")
    async def v3_status():
        require_v3()
        reasons = readiness_reasons(hub, config, metrics, trust, node_mesh, federation)
        return {
            "service": "particle-masterserver",
            "version": 3,
            "nodeId": config.node_id,
            "ready": not reasons,
            "readinessReasons": reasons,
            "relayStartupRemainingSeconds": relay_startup_remaining(federation),
            "stateless": True,
            "atlas": {
                "enabled": config.v3_atlas_enabled,
                "meshPropagation": config.v3_atlas_mesh_enabled and config.node_mesh_enabled,
                "records": atlas.count(),
            },
            "uptimeSeconds": max(0, int(time.time()) - trust.started_at),
        }

    @router.get("/v3/manifest")
    async def v3_manifest():
        require_v3()
        return JSONResponse(trust.manifest_v3())

    @router.post("/v3/admission")
    async def v3_admission(request: Request):
        require_v3()
        client_key = request.client.host if request.client else "unknown"
        if not admission_limiter.allow(client_key):
            metrics.increment("v3_admission_rate_rejections")
            raise HTTPException(status_code=429, detail="V3 admission rate limit exceeded", headers={"Retry-After": "1"})
        body = await _bounded_json_request(request, config.max_frame_bytes)
        if set(body) != {"publicKeyHex", "nonce", "protocol", "capabilities", "manifestHash"}:
            raise HTTPException(status_code=400, detail="V3 admission request fields are invalid")
        public_key_hex = body.get("publicKeyHex")
        nonce = body.get("nonce")
        capabilities = body.get("capabilities")
        if (
            not isinstance(public_key_hex, str)
            or not isinstance(nonce, str) or not 16 <= len(nonce.encode("utf-8")) <= 128
            or body.get("protocol") != PROTOCOL_VERSIONS["SESSION_V3"]
            or not isinstance(capabilities, list) or len(capabilities) > 16
            or not all(isinstance(value, str) and 1 <= len(value) <= 64 for value in capabilities)
        ):
            metrics.increment("v3_admission_rejections")
            raise HTTPException(status_code=400, detail="V3 admission identity or capabilities are invalid")
        current_manifest = trust.manifest_v3()
        manifest_hash = trust.manifest_hash(current_manifest)
        if not hmac.compare_digest(str(body.get("manifestHash", "")), manifest_hash):
            metrics.increment("v3_manifest_binding_rejections")
            raise HTTPException(status_code=409, detail="V3 manifest binding is stale or invalid")
        try:
            await asyncio.wait_for(admission_crypto_slots.acquire(), timeout=config.admission_crypto_wait_seconds)
        except asyncio.TimeoutError as exc:
            metrics.increment("v3_admission_load_rejections")
            raise HTTPException(status_code=503, detail="V3 admission capacity unavailable", headers={"Retry-After": "1"}) from exc
        try:
            if not _is_p256_point(public_key_hex):
                metrics.increment("v3_admission_rejections")
                raise HTTPException(status_code=400, detail="V3 admission public key is invalid")
            grant = trust.issue_admission_v3(public_key_hex, nonce, capabilities)
            metrics.increment("v3_admissions_issued")
        finally:
            admission_crypto_slots.release()
        return {
            "grant": grant,
            "capabilities": grant["payload"]["capabilities"],
            "expiresAt": grant["payload"]["expiresAt"],
            "nodeId": config.node_id,
            "manifestHash": manifest_hash,
        }

    @router.post("/v3/turn")
    async def v3_turn(request: Request):
        # /v2/turn's ICE configuration for V3 grants: the same issuer and the same per-address budget.
        require_v3()
        client_key = request.client.host if request.client else "unknown"
        if not turn_limiter.allow(client_key):
            metrics.increment("v3_turn_rate_rejections")
            raise HTTPException(status_code=429, detail="TURN rate limit exceeded", headers={"Retry-After": "1"})
        body = await _bounded_json_request(request, config.max_frame_bytes)
        if set(body) != {"grant", "publicKeyHex"}:
            raise HTTPException(status_code=400, detail="V3 TURN request fields are invalid")
        grant = body.get("grant")
        public_key_hex = body.get("publicKeyHex")
        if not isinstance(grant, dict) or not isinstance(public_key_hex, str) or not trust.verify_admission_v3(
            grant, public_key_hex,
        ):
            raise HTTPException(status_code=401, detail="valid V3 admission grant required")
        try:
            credentials = await turn_issuer.issue(public_key_hex)
        except (ValueError, TypeError):
            raise HTTPException(status_code=503, detail="TURN is unavailable", headers={"Retry-After": "1"}) from None
        if credentials.get("relayAvailable") is False:
            metrics.increment("v3_direct_ice_configurations_issued")
        else:
            metrics.increment("v3_turn_credentials_issued")
        return credentials

    @router.post("/v3/atlas")
    async def atlas_publish(request: Request):
        require_atlas()
        client_key = request.client.host if request.client else "unknown"
        if not atlas_limiter.allow(client_key):
            metrics.increment("v3_atlas_rate_rejections")
            raise HTTPException(status_code=429, detail="V3 Atlas rate limit exceeded", headers={"Retry-After": "1"})
        body = await _bounded_json_request(request, config.max_frame_bytes)
        if set(body) != {"grant", "publicKeyHex", "advertisement"}:
            raise HTTPException(status_code=400, detail="V3 Atlas publish fields are invalid")
        public_key_hex = body.get("publicKeyHex")
        if not isinstance(public_key_hex, str) or not trust.verify_admission_v3(
            body.get("grant"), public_key_hex, "atlas-publish",
        ):
            raise HTTPException(status_code=401, detail="V3 Atlas publish admission is invalid")
        try:
            created = atlas.publish(body.get("advertisement"), expected_key_hex=public_key_hex)
        except AtlasValidationError as exc:
            metrics.increment("v3_atlas_rejections")
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if created:
            await node_mesh.publish_atlas(body["advertisement"])
        return {"accepted": True, "duplicate": not created, "expiresAt": body["advertisement"]["expiresAt"]}

    @router.post("/v3/atlas/query")
    async def atlas_query(request: Request):
        require_atlas()
        client_key = request.client.host if request.client else "unknown"
        if not atlas_limiter.allow(client_key):
            metrics.increment("v3_atlas_rate_rejections")
            raise HTTPException(status_code=429, detail="V3 Atlas rate limit exceeded", headers={"Retry-After": "1"})
        body = await _bounded_json_request(request, config.max_frame_bytes)
        if set(body) != {"grant", "publicKeyHex", "scopeTag"}:
            raise HTTPException(status_code=400, detail="V3 Atlas query fields are invalid")
        public_key_hex = body.get("publicKeyHex")
        if not isinstance(public_key_hex, str) or not trust.verify_admission_v3(
            body.get("grant"), public_key_hex, "atlas-query",
        ):
            raise HTTPException(status_code=401, detail="V3 Atlas query admission is invalid")
        try:
            records = atlas.query(body.get("scopeTag"))
        except AtlasValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"records": records, "count": len(records)}

    @router.websocket("/v3/ws")
    async def v3_websocket(websocket: WebSocket):
        if not config.advertise_v3:
            await websocket.close(code=1008, reason="V3 not advertised")
            return
        if not _origin_allowed(websocket, config):
            metrics.increment("v3_origin_rejections")
            await websocket.close(code=1008, reason="origin not allowed")
            return
        await websocket.accept()
        session_id = hub.admit_session(websocket)
        if session_id is None:
            await websocket.close(code=1013, reason="capacity")
            return
        proof_deadline = time.monotonic() + config.proof_deadline_seconds
        metrics.increment("v3_sessions_created")
        try:
            while True:
                session = hub.sessions.get(session_id)
                if session is None:
                    break
                if session["proven"]:
                    raw = await receive_text_frame(websocket)
                else:
                    remaining = proof_deadline - time.monotonic()
                    if remaining <= 0:
                        raise asyncio.TimeoutError
                    raw = await asyncio.wait_for(receive_text_frame(websocket), timeout=remaining)
                if len(raw.encode("utf-8")) > config.max_frame_bytes:
                    await _v3_error(websocket, "frame-too-large", "message exceeds max frame size")
                    continue
                if not hub.rate_limiter.check(session_id, "MESSAGE"):
                    metrics.increment("v3_rate_rejections")
                    await _v3_error(websocket, "rate-limited", "inbound message rate exceeded")
                    await websocket.close(code=1008, reason="message rate exceeded")
                    break
                if not hub.global_message_limiter.try_consume():
                    metrics.increment("v3_global_rate_rejections")
                    await _v3_error(websocket, "capacity", "global message capacity exceeded")
                    await websocket.close(code=1013, reason="global message capacity")
                    break
                message = None
                try:
                    message = loads_strict(
                        raw, max_bytes=config.max_frame_bytes, max_depth=config.max_json_depth,
                        max_nodes=config.max_json_nodes, max_string_bytes=config.max_frame_bytes,
                    )
                    validate_v3_message(message)
                except StrictJsonError:
                    await _v3_error(websocket, "bad-json", "message is not valid JSON")
                    continue
                except ProtocolError as exc:
                    await _v3_error(websocket, exc.code, exc.message, message.get("id") if isinstance(message, dict) else None)
                    continue
                await _handle_v3_message(
                    hub, config, trust, metrics, rendezvous_global_limiter,
                    session_id, websocket, message, node_mesh=node_mesh,
                )
        except asyncio.TimeoutError:
            metrics.increment("v3_proof_timeouts")
            await _v3_error(websocket, "proof-timeout", "did not complete PROVE within the deadline")
            try:
                await websocket.close(code=1008, reason="proof timeout")
            except Exception:
                pass
        except WebSocketDisconnect:
            pass
        finally:
            session = hub.sessions.get(session_id)
            if session is not None:
                for route_tag in list(session["routes"]):
                    await node_mesh.v3.remove(route_tag, session_id)
            hub.remove_session(session_id)
            metrics.increment("v3_sessions_removed")

    return router


async def _handle_v3_message(
    hub: Hub,
    config: Config,
    trust: NodeTrust,
    metrics: Metrics,
    global_limiter: TokenBucket,
    session_id: str,
    websocket: WebSocket,
    message: dict,
    node_mesh=None,
) -> None:
    session = hub.sessions[session_id]
    msg_type = message["type"]
    payload = message.get("payload") or {}
    if not session["proven"] and msg_type not in {"HELLO", "PROVE", "PING"}:
        await _v3_error(websocket, "not-proven", "complete HELLO/PROVE before other operations", message.get("id"))
        return
    if msg_type == "HELLO":
        if session.get("challenge") is not None or session["proven"]:
            await _v3_error(websocket, "invalid-state", "HELLO is only valid once", message.get("id"))
            return
        identity_key_hex = payload["identityKeyHex"]
        encryption_key_hex = payload["encryptionKeyHex"]
        if not _is_p256_point(identity_key_hex) or not _is_p256_point(encryption_key_hex) or not trust.verify_admission_v3(
            payload["grant"], identity_key_hex, "opaque-rendezvous",
        ):
            metrics.increment("v3_admission_rejections")
            await _v3_error(websocket, "bad-grant", "V3 admission grant is invalid or expired", message.get("id"))
            return
        public_key_raw = bytes.fromhex(identity_key_hex)
        challenge = generate_challenge()
        session["challenge"] = challenge
        session["public_key_raw"] = public_key_raw
        hub.set_v3_identity(session_id, identity_key_hex, encryption_key_hex)
        manifest = trust.manifest_v3()
        await send_json_frame(websocket, {
            "protocol": PROTOCOL_VERSIONS["SESSION_V3"],
            "type": "CHALLENGE",
            "inReplyTo": message.get("id"),
            "payload": {
                "sessionId": session_id,
                "challengeHex": challenge.hex(),
                "nodeId": config.node_id,
                "manifestHash": trust.manifest_hash(manifest),
            },
        })
    elif msg_type == "PROVE":
        if session["proven"] or session.get("challenge") is None:
            await _v3_error(websocket, "invalid-state", "PROVE must follow HELLO", message.get("id"))
            return
        if not hub.rate_limiter.check(session_id, "PROVE"):
            await _v3_error(websocket, "rate-limited", "proof attempt limit exceeded", message.get("id"))
            await websocket.close(code=1008, reason="proof attempt limit exceeded")
            return
        if not verify_signature(session["public_key_raw"], session["challenge"], bytes.fromhex(payload["signatureHex"])):
            metrics.increment("v3_proof_failures")
            await _v3_error(websocket, "prove-failed", "signature did not verify", message.get("id"))
            return
        if not hub.claim_admission_key(session_id, session["public_key_raw"]):
            await _v3_error(websocket, "capacity", "admission key session limit reached", message.get("id"))
            await websocket.close(code=1013, reason="admission key capacity")
            hub.remove_session(session_id)
            return
        session["proven"] = True
        session["challenge"] = None
        hub.touch_heartbeat(session_id)
        metrics.increment("v3_proof_successes")
        await send_json_frame(websocket, {
            "protocol": PROTOCOL_VERSIONS["SESSION_V3"], "type": "SESSION_READY", "inReplyTo": message.get("id"),
            "payload": {"sessionId": session_id, "routeLeaseSeconds": config.route_lease_seconds},
        })
    elif msg_type == "PING":
        if not hub.rate_limiter.check(session_id, "HEARTBEAT"):
            metrics.increment("v3_rate_rejections")
            await _v3_error(websocket, "rate-limited", "PING rate limit exceeded", message.get("id"))
        else:
            hub.touch_heartbeat(session_id)
            await send_json_frame(websocket, {
                "protocol": PROTOCOL_VERSIONS["SESSION_V3"], "type": "PONG", "inReplyTo": message.get("id"),
            })
    elif msg_type == "ATTACH_ROUTE":
        # Authenticated handler admissions only; these are global aggregates,
        # not proof that a client received its reply or a route stayed live.
        metrics.increment("v3_attach_attempts")
        tag = payload["routeTag"]
        offer = session.get("v3_detached_route")
        if offer is not None and offer[1] <= time.monotonic():
            session.pop("v3_detached_route", None)
            offer = None
        reentry = bool(offer and offer[0] == tag and tag not in session["routes"]
                       and hub.rate_limiter.check(session_id, "V3_ROUTE_REENTRY"))
        if not reentry and not hub.rate_limiter.check(session_id, "ATTACH_ROUTE"):
            metrics.increment("v3_attach_rate_rejections")
            await _v3_error(websocket, "rate-limited", "ATTACH_ROUTE rate limit exceeded", message.get("id"))
            return
        try:
            hub.attach_route(session_id, tag)
        except ValueError:
            await _v3_error(websocket, "too-many-routes", "session route limit reached", message.get("id"))
            return
        if node_mesh is not None and not await node_mesh.v3.register(tag, session_id):
            hub.detach_route(session_id, tag)
            await _v3_error(websocket, "capacity", "federated route capacity reached", message.get("id"))
            return
        # Commit eligibility only after local and federated admission. A failed
        # attempt still pays its rate token, and cannot create a live route.
        if offer is not None and offer[0] == tag:
            session.pop("v3_detached_route", None)
        if reentry:
            metrics.increment("v3_attach_reentry_accepted")
        else:
            session["v3_paid_route"] = tag
        metrics.increment("v3_attach_accepted")
        await send_json_frame(websocket, {
            "protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "ATTACH_ROUTE", "inReplyTo": message.get("id"),
            "payload": {"routeTag": payload["routeTag"], "ok": True, "leaseSeconds": config.route_lease_seconds},
        })
    elif msg_type == "DETACH_ROUTE":
        tag = payload["routeTag"]
        until = 0.0
        if session.get("v3_paid_route") == tag:
            session.pop("v3_paid_route")
            until = min(hub.routes.get(tag, {}).get(session_id, 0.0), time.monotonic() + 15.0)
        hub.detach_route(session_id, tag)
        if node_mesh is not None:
            await node_mesh.v3.remove(tag, session_id)
        if until > time.monotonic():
            # One offer per session, never a new offer from a discounted attach.
            session["v3_detached_route"] = (tag, until)
            metrics.increment("v3_attach_reentry_offers")
        await send_json_frame(websocket, {
            "protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "DETACH_ROUTE", "inReplyTo": message.get("id"),
            "payload": {"routeTag": payload["routeTag"], "ok": True},
        })
    elif msg_type == "DISCOVER":
        route_tag = payload["routeTag"]
        target = payload.get("targetSessionId")
        if target is not None:
            if session.get("protocol_version") != 3 or not hub.route_attachment_is_live(session_id, route_tag):
                await _v3_error(websocket, "not-attached", "attach before discovery", message.get("id"))
                return
            # This capability resolves only sessions owned by this master. An
            # empty reply says nothing about membership on federated masters.
            peer = (hub.v3_peer_descriptor(target)
                    if target != session_id and hub.route_attachment_is_live(target, route_tag) else None)
            response = {"routeTag": route_tag, "targetSessionId": target, "peers": [peer] if peer is not None else []}
        else:
            if route_tag not in session["routes"]:
                await _v3_error(websocket, "not-attached", "attach before discovery", message.get("id"))
                return
            remote = await node_mesh.v3.discover(route_tag) if node_mesh is not None else []
            peers = hub.bounded_peer_window(
                session_id,
                route_tag,
                hub.v3_route_peer_descriptors(route_tag, exclude=session_id) + remote,
                config.max_fanout,
            )
            response = {"routeTag": route_tag, "peers": peers}
        await send_json_frame(websocket, {
            "protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "PEERS", "inReplyTo": message.get("id"),
            "payload": response,
        })
    elif msg_type == "RENDEZVOUS":
        await _handle_v3_rendezvous(hub, config, metrics, global_limiter, session_id, websocket, message, node_mesh=node_mesh)


async def _handle_v3_rendezvous(
    hub: Hub,
    config: Config,
    metrics: Metrics,
    global_limiter: TokenBucket,
    session_id: str,
    websocket: WebSocket,
    message: dict,
    node_mesh=None,
) -> None:
    payload = message["payload"]
    route_tag = payload["routeTag"]
    session = hub.sessions[session_id]
    if route_tag not in session["routes"]:
        await _v3_error(websocket, "not-attached", "sender is not attached to route", message.get("id"))
        return
    if (
        payload["fromSessionId"] != session_id
        or payload["senderKeyId"] != session.get("identity_key_id")
        or payload["senderIdentityKeyHex"] != session.get("identity_key_hex")
    ):
        await _v3_error(websocket, "sender-mismatch", "sender binding does not match the proven session", message.get("id"))
        return
    now = int(time.time())
    if not now - 5 <= payload["expiresAt"] <= now + 300:
        await _v3_error(websocket, "expired-rendezvous", "rendezvous expiry is outside the accepted window", message.get("id"))
        return
    if not hub.rate_limiter.check(session_id, "RENDEZVOUS_V3") or not global_limiter.try_consume():
        metrics.increment("v3_rendezvous_rate_rejections")
        await _v3_error(websocket, "rate-limited", "rendezvous capacity exceeded", message.get("id"))
        return
    signed_fields = {key: value for key, value in payload.items() if key != "signatureHex"}
    if not verify_signature(session["public_key_raw"], canonical_json_bytes(signed_fields), bytes.fromhex(payload["signatureHex"])):
        metrics.increment("v3_rendezvous_signature_rejections")
        await _v3_error(websocket, "bad-rendezvous-signature", "sender signature did not verify", message.get("id"))
        return
    replay_key = f"v3:{session_id}:{payload['messageId']}:{payload['sequence']}"
    if payload["sequence"] <= session["last_signal_sequence"] or not hub.check_and_mark_seen(
        replay_key, config.dedupe_window_seconds,
    ):
        metrics.increment("v3_replay_rejections")
        await _v3_error(websocket, "replay", "message id and sequence were already accepted", message.get("id"))
        return
    target_id = payload["toSessionId"]
    target = hub.v3_peer_descriptor(target_id)
    remote = None
    if target is None and node_mesh is not None:
        remote = node_mesh.v3.remote_descriptor(route_tag, target_id)
        if remote is not None:
            target = remote["peer"]
    if (
        target is None
        or (remote is None and target_id not in hub.route_subscribers(route_tag, exclude=session_id))
        or not hmac.compare_digest(target["keyId"], payload["keyId"])
    ):
        await _v3_error(websocket, "unknown-recipient", "recipient is unavailable or key binding differs", message.get("id"))
        return
    session["last_signal_sequence"] = payload["sequence"]
    outgoing = {
        "protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"],
        "type": "RENDEZVOUS",
        "id": message.get("id"),
        "payload": dict(payload),
    }
    started = time.perf_counter()
    delivered = await node_mesh.v3.forward(route_tag, target_id, outgoing) if remote is not None else await hub.send_session(target_id, outgoing)
    metrics.observe("v3_rendezvous_seconds", time.perf_counter() - started)
    metrics.increment("v3_rendezvous_deliveries", 1 if delivered else 0)
    await send_json_frame(websocket, {
        "protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"],
        "type": "RENDEZVOUS_ACK",
        "inReplyTo": message.get("id"),
        "payload": {"messageId": payload["messageId"], "accepted": True, "delivered": bool(delivered)},
    })


async def _v3_error(websocket: WebSocket, code: str, message: str, in_reply_to: str | None = None) -> None:
    try:
        await send_json_frame(websocket, {
            "protocol": PROTOCOL_VERSIONS["SESSION_V3"],
            "type": "ERROR",
            "code": code,
            "message": message,
            "inReplyTo": in_reply_to,
        })
    except WebSocketDisconnect:
        raise
    except Exception:
        pass
