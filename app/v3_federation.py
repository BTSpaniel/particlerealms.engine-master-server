# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Pinned, root-bound V3 discovery and opaque signaling over the existing node mesh.

This module transports ephemeral peer descriptors, never application authority or
State Channel snapshots. V2 retains its existing rendezvous-owner protocol.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
import uuid

from .canonical import canonical_json_bytes
from .hub import REPLAY_FEDERATION
from .protocol import ProtocolError, validate_v3_message
from .session_crypto import _load_public_key, verify_signature
from .strict_json import StrictJsonError, loads_strict


V3_NODE_MESSAGES = frozenset({
    "V3_ROUTE_REGISTER", "V3_ROUTE_REMOVE", "V3_ROUTE_QUERY", "V3_ROUTE_RESULT",
    "V3_RENDEZVOUS_FORWARD", "V3_RENDEZVOUS_ACK",
})
DESCRIPTOR_FORMAT = "particle-v3-route-descriptor/1"
PEER_FIELDS = frozenset({"sessionId", "identityKeyHex", "identityKeyId", "encryptionKeyHex", "keyId"})


class V3Federation:
    def __init__(self, mesh):
        self.mesh = mesh
        self.config = mesh.config
        self.records: dict[tuple[str, str], dict] = {}
        self.pending: dict[str, tuple[str, asyncio.Future]] = {}
        self.query_offsets: dict[str, int] = {}

    def _context(self) -> dict:
        return {
            "networkRootId": self.config.network_root_id,
            "networkRootVersion": self.config.network_root_version,
            "networkRootRollbackVersion": self.config.network_root_rollback_version,
            "membershipEpoch": self.config.node_mesh_membership_epoch,
        }

    def _context_matches(self, payload: dict) -> bool:
        return all(type(payload.get(key)) is type(value) and payload[key] == value for key, value in self._context().items())

    def _descriptor(self, route_tag: str, session_id: str) -> dict | None:
        peer = self.mesh.hub.v3_peer_descriptor(session_id)
        if peer is None or session_id not in self.mesh.hub.route_subscribers(route_tag):
            return None
        payload = {
            **self._context(), "format": DESCRIPTOR_FORMAT, "nodeId": self.config.node_id,
            "routeTag": route_tag, "peer": peer,
            "expiresAt": int(time.time() + self.config.route_lease_seconds),
        }
        return {"descriptor": self.mesh.trust.sign_object(payload), "signingPublicKeyHex": self.mesh.trust.public_key_raw.hex()}

    def _verified(self, wrapper, *, route_tag: str | None = None, origin: str | None = None) -> dict | None:
        try:
            if not isinstance(wrapper, dict) or set(wrapper) != {"descriptor", "signingPublicKeyHex"}:
                return None
            signed = wrapper["descriptor"]
            payload = signed["payload"]
            if set(payload) != {*self._context(), "format", "nodeId", "routeTag", "peer", "expiresAt"}:
                return None
            if payload["format"] != DESCRIPTOR_FORMAT or not self._context_matches(payload):
                return None
            node_id = payload["nodeId"]
            trusted = self.mesh.trusted.get(node_id)
            pin = self.mesh.trust.key_id if node_id == self.config.node_id else trusted.server_key_pin if trusted else None
            key_hex = wrapper["signingPublicKeyHex"]
            if not isinstance(key_hex, str) or len(key_hex) != 130:
                return None
            key = bytes.fromhex(key_hex)
            if pin is None or hashlib.sha256(key).hexdigest() != pin or not self.mesh.trust.verify_signed_object(signed, key):
                return None
            if origin is not None and node_id != origin:
                return None
            route = payload["routeTag"]
            if not isinstance(route, str) or len(route) != 64 or any(c not in "0123456789abcdef" for c in route):
                return None
            if route_tag is not None and route != route_tag:
                return None
            expires = payload["expiresAt"]
            if type(expires) is not int or not int(time.time()) < expires <= int(time.time()) + self.config.route_lease_seconds + self.config.node_mesh_max_clock_skew_seconds:
                return None
            peer = payload["peer"]
            if not isinstance(peer, dict) or set(peer) != PEER_FIELDS or not isinstance(peer["sessionId"], str) or not 1 <= len(peer["sessionId"]) <= 64:
                return None
            for key_name, id_name in (("identityKeyHex", "identityKeyId"), ("encryptionKeyHex", "keyId")):
                value = peer[key_name]
                if not isinstance(value, str) or len(value) != 130:
                    return None
                raw = bytes.fromhex(value)
                _load_public_key(raw)
                if hashlib.sha256(raw).hexdigest() != peer[id_name]:
                    return None
            if node_id != self.config.node_id and peer["sessionId"] in self.mesh.hub.sessions:
                return None
            return payload
        except (KeyError, TypeError, ValueError):
            return None

    def prune(self) -> None:
        now = int(time.time())
        for scope, wrapper in list(self.records.items()):
            payload = wrapper["descriptor"]["payload"]
            if payload["expiresAt"] <= now or (payload["nodeId"] != self.config.node_id and payload["nodeId"] not in self.mesh.connections):
                self.records.pop(scope, None)
        active_routes = {scope[0] for scope in self.records}
        self.query_offsets = {route: offset for route, offset in self.query_offsets.items() if route in active_routes}
        self.mesh.metrics.gauge("node_mesh_v3_descriptors", len(self.records))

    def _store(self, wrapper, *, route_tag=None, origin=None) -> bool:
        payload = self._verified(wrapper, route_tag=route_tag, origin=origin)
        if payload is None:
            self.mesh.metrics.increment("node_mesh_v3_descriptor_rejections")
            return False
        scope = (payload["routeTag"], payload["peer"]["sessionId"])
        previous = self.records.get(scope)
        if previous and previous["descriptor"]["payload"]["nodeId"] != payload["nodeId"]:
            return False
        if scope not in self.records and len(self.records) + self.mesh._route_descriptor_count >= self.config.node_mesh_max_route_descriptors:
            self.mesh.metrics.increment("node_mesh_descriptor_capacity_rejections")
            return False
        self.records[scope] = wrapper
        self.mesh.metrics.gauge("node_mesh_v3_descriptors", len(self.records))
        return True

    async def _send(self, connection, kind: str, payload: dict) -> bool:
        return await self.mesh._bounded_send(connection, self.mesh._message(kind, {**self._context(), **payload}))

    async def register(self, route_tag: str, session_id: str) -> bool:
        if not self.config.node_mesh_enabled:
            return True
        self.prune()
        wrapper = self._descriptor(route_tag, session_id)
        if wrapper is None or not self._store(wrapper):
            return False
        await asyncio.gather(*(self._send(connection, "V3_ROUTE_REGISTER", {"record": wrapper})
                               for connection in self.mesh.connections.values()), return_exceptions=True)
        return True

    async def remove(self, route_tag: str, session_id: str) -> None:
        self.records.pop((route_tag, session_id), None)
        if self.config.node_mesh_enabled:
            await asyncio.gather(*(self._send(connection, "V3_ROUTE_REMOVE", {"routeTag": route_tag, "sessionId": session_id})
                                   for connection in self.mesh.connections.values()), return_exceptions=True)

    async def rebalance(self) -> None:
        self.prune()
        for session_id, session in list(self.mesh.hub.sessions.items()):
            if session.get("proven") and session.get("protocol_version") == 3:
                for route in list(session["routes"]):
                    await self.register(route, session_id)

    async def _request(self, node_id: str, kind: str, payload: dict):
        connection = self.mesh.connections.get(node_id)
        if connection is None or self.mesh._pending_operation_count() >= self.config.node_mesh_max_pending_operations:
            return None
        request_id = uuid.uuid4().hex
        future = asyncio.get_running_loop().create_future()
        self.pending[request_id] = (node_id, future)
        try:
            if not await self._send(connection, kind, {**payload, "requestId": request_id}):
                return None
            return await asyncio.wait_for(future, self.config.node_mesh_ack_timeout_seconds)
        except asyncio.TimeoutError:
            return None
        finally:
            self.pending.pop(request_id, None)

    async def discover(self, route_tag: str) -> list[dict]:
        if not self.config.node_mesh_enabled:
            return []
        self.prune()
        results = await asyncio.gather(*(self._request(node, "V3_ROUTE_QUERY", {"routeTag": route_tag})
                                         for node in self.mesh.connections), return_exceptions=True)
        for result in results:
            if isinstance(result, list):
                for wrapper in result:
                    self._store(wrapper, route_tag=route_tag)
        return [wrapper["descriptor"]["payload"]["peer"] for (route, _), wrapper in self.records.items() if route == route_tag]

    def remote_descriptor(self, route_tag: str, session_id: str) -> dict | None:
        self.prune()
        wrapper = self.records.get((route_tag, session_id))
        payload = self._verified(wrapper, route_tag=route_tag) if wrapper else None
        return payload if payload and payload["nodeId"] != self.config.node_id else None

    async def forward(self, route_tag: str, target_session_id: str, envelope: dict) -> bool:
        target = self.remote_descriptor(route_tag, target_session_id)
        sender = self._descriptor(route_tag, envelope["payload"]["fromSessionId"])
        if target is None or sender is None:
            return False
        response = await self._request(target["nodeId"], "V3_RENDEZVOUS_FORWARD", {
            "routeTag": route_tag, "targetSessionId": target_session_id, "sender": sender, "envelope": envelope,
        })
        return response is True

    async def handle(self, node_id: str, connection, kind: str, payload: dict) -> None:
        if not self.config.node_mesh_enabled or node_id not in self.mesh.trusted or not self._context_matches(payload):
            self.mesh.metrics.increment("node_mesh_v3_context_rejections")
            return
        if kind == "V3_ROUTE_REGISTER":
            self.prune()
            self._store(payload.get("record"), origin=node_id)
        elif kind == "V3_ROUTE_REMOVE":
            scope = (payload.get("routeTag"), payload.get("sessionId"))
            if all(isinstance(value, str) for value in scope):
                previous = self.records.get(scope)
                if previous and previous["descriptor"]["payload"]["nodeId"] == node_id:
                    self.records.pop(scope, None)
        elif kind == "V3_ROUTE_QUERY":
            await self._query_reply(connection, payload)
        elif kind in {"V3_ROUTE_RESULT", "V3_RENDEZVOUS_ACK"}:
            request_id = payload.get("requestId")
            pending = self.pending.get(request_id) if isinstance(request_id, str) else None
            if pending and pending[0] == node_id and not pending[1].done():
                value = payload.get("records") if kind == "V3_ROUTE_RESULT" else payload.get("delivered") is True
                pending[1].set_result(value if not isinstance(value, list) else value[:self.config.max_fanout])
        elif kind == "V3_RENDEZVOUS_FORWARD":
            delivered = await self._deliver(node_id, payload)
            await self._send(connection, "V3_RENDEZVOUS_ACK", {"requestId": payload.get("requestId"), "delivered": delivered})

    async def _query_reply(self, connection, payload: dict) -> None:
        route = payload.get("routeTag")
        request_id = payload.get("requestId")
        if not isinstance(route, str) or len(route) != 64 or not isinstance(request_id, str) or len(request_id) > 64:
            return
        self.prune()
        candidates = [record for (record_route, _), record in self.records.items() if record_route == route]
        records = []
        offset = self.query_offsets.get(route, 0) % max(1, len(candidates))
        for index in range(min(len(candidates), self.config.max_fanout)):
            candidate = candidates[(offset + index) % len(candidates)]
            message = self.mesh._message("V3_ROUTE_RESULT", {**self._context(), "requestId": request_id, "records": [*records, candidate]})
            try:
                loads_strict(canonical_json_bytes(message), max_bytes=self.config.max_frame_bytes,
                             max_depth=self.config.max_json_depth, max_nodes=self.config.max_json_nodes,
                             max_string_bytes=self.config.max_frame_bytes)
            except StrictJsonError:
                break
            records.append(candidate)
        if candidates:
            self.query_offsets[route] = offset + max(1, len(records))
        await self._send(connection, "V3_ROUTE_RESULT", {"requestId": request_id, "records": records})

    async def _deliver(self, node_id: str, request: dict) -> bool:
        envelope = request.get("envelope")
        try:
            validate_v3_message(envelope)
            payload = envelope["payload"]
            route = request.get("routeTag")
            target_id = request.get("targetSessionId")
            source = self._verified(request.get("sender"), route_tag=route, origin=node_id)
            target = self.mesh.hub.v3_peer_descriptor(target_id)
            if (envelope["type"] != "RENDEZVOUS" or source is None or target is None
                or payload["routeTag"] != route or payload["toSessionId"] != target_id
                or target_id not in self.mesh.hub.route_subscribers(route)
                or payload["fromSessionId"] != source["peer"]["sessionId"]
                or payload["senderIdentityKeyHex"] != source["peer"]["identityKeyHex"]
                or payload["senderKeyId"] != source["peer"]["identityKeyId"]
                or payload["keyId"] != target["keyId"]
                or not int(time.time()) - 5 <= payload["expiresAt"] <= int(time.time()) + 300):
                return False
            signed = {key: value for key, value in payload.items() if key != "signatureHex"}
            if not verify_signature(bytes.fromhex(source["peer"]["identityKeyHex"]), canonical_json_bytes(signed), bytes.fromhex(payload["signatureHex"])):
                return False
            replay = f"v3-mesh:{node_id}:{payload['fromSessionId']}:{payload['messageId']}:{payload['sequence']}"
            if not self.mesh.hub.check_and_mark_seen(
                replay, self.config.dedupe_window_seconds,
                domain=REPLAY_FEDERATION, principal=source["peer"]["identityKeyId"],
            ):
                return False
            sequence_key = f"v3-mesh-sequence:{node_id}:{payload['fromSessionId']}:{payload['sequence']}"
            if not self.mesh.hub.check_and_mark_seen(
                sequence_key, self.config.dedupe_window_seconds,
                domain=REPLAY_FEDERATION, principal=source["peer"]["identityKeyId"],
            ):
                return False
            if not self.mesh.hub.global_message_limiter.try_consume():
                self.mesh.metrics.increment("node_mesh_v3_capacity_rejections")
                return False
            delivered = await self.mesh.hub.send_session(target_id, envelope)
            self.mesh.metrics.increment("node_mesh_v3_rendezvous_deliveries", int(delivered))
            return delivered
        except (KeyError, TypeError, ValueError, ProtocolError):
            self.mesh.metrics.increment("node_mesh_v3_rendezvous_rejections")
            return False

    def stop(self) -> None:
        for _, future in self.pending.values():
            if not future.done():
                future.cancel()
        self.pending.clear()
        self.records.clear()
        self.query_offsets.clear()
