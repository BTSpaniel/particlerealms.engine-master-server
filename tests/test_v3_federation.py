# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Two-operator V3 federation regressions; all sockets and keys stay in memory."""

import asyncio
from copy import deepcopy
from dataclasses import replace
import json
import time

from app.canonical import canonical_json_bytes
from app.config import Config
from app.hub import Hub
from app.metrics import Metrics
from app.node_mesh import NodeMesh
from app.protocol import PROTOCOL_VERSIONS
from app.rate_limits import TokenBucket
from app.trust import NodeTrust
from app.v3 import _handle_v3_message, _handle_v3_rendezvous
from .test_v3 import _identity, _rendezvous_payload, _sign


ROUTE = "c" * 64


class ClientSocket:
    def __init__(self):
        self.messages = []

    async def send_json(self, message):
        self.messages.append(message)

    async def close(self, **kwargs):
        return None


class NodeLink:
    def __init__(self, origin, destination):
        self.origin = origin
        self.destination = destination
        self.messages = []

    async def send(self, value):
        message = json.loads(value)
        self.messages.append(message)
        reverse = self.destination.connections[self.origin.config.node_id]
        await self.destination._handle_message(self.origin.config.node_id, reverse, message)

    async def close(self):
        return None


def fleet(**overrides):
    config_a = Config(node_id="operator-a", node_mesh_ack_timeout_seconds=0.1, **overrides)
    config_b = Config(node_id="operator-b", node_mesh_ack_timeout_seconds=0.1, **overrides)
    trust_a, trust_b = NodeTrust(config_a), NodeTrust(config_b)
    trust_a.instance_id, trust_b.instance_id = "1" * 32, "2" * 32
    nodes = []
    for config, trust, other_config, other_trust in (
        (config_a, trust_a, config_b, trust_b), (config_b, trust_b, config_a, trust_a),
    ):
        config = replace(config, node_mesh_enabled=True, node_mesh_require_mtls=False,
                         trusted_nodes_json=json.dumps([{"nodeId": other_config.node_id,
                             "url": f"wss://{other_config.node_id}.thirdparty.example/v2/node",
                             "serverKeyPin": other_trust.key_id}]))
        metrics = Metrics()
        nodes.append(NodeMesh(config, Hub(config, metrics), trust, metrics))
    a, b = nodes
    a.connections[b.config.node_id] = NodeLink(a, b)
    b.connections[a.config.node_id] = NodeLink(b, a)
    return a, b


def session(node, route=ROUTE):
    private, public = _identity()
    socket = ClientSocket()
    session_id = node.hub.create_session(socket)
    node.hub.set_v3_identity(session_id, public.hex(), public.hex())
    node.hub.sessions[session_id]["public_key_raw"] = public
    node.hub.sessions[session_id]["proven"] = True
    node.hub.attach_route(session_id, route)
    return session_id, private, public, socket


async def shutdown(*nodes):
    for node in nodes:
        await node.stop()
        for session_id in list(node.hub.sessions):
            node.hub.remove_session(session_id)


def test_clients_on_separate_operators_discover_and_exchange_signed_v3_rendezvous():
    async def check():
        a, b = fleet()
        try:
            sender, private, public, sender_socket = session(a)
            target, _, target_public, target_socket = session(b)
            assert await a.v3.register(ROUTE, sender)
            assert await b.v3.register(ROUTE, target)
            await _handle_v3_message(a.hub, a.config, a.trust, a.metrics, TokenBucket(100, 100), sender,
                sender_socket, {"protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "DISCOVER", "id": "discover",
                                "payload": {"routeTag": ROUTE}}, node_mesh=a)
            assert sender_socket.messages[-1]["inReplyTo"] == "discover"
            assert sender_socket.messages[-1]["payload"]["routeTag"] == ROUTE
            assert target in {peer["sessionId"] for peer in sender_socket.messages[-1]["payload"]["peers"]}
            payload = _rendezvous_payload(private, public, sender, target, target_public, ROUTE, "remote-message")
            envelope = {"protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "RENDEZVOUS", "id": "remote", "payload": payload}
            await _handle_v3_rendezvous(a.hub, a.config, a.metrics, TokenBucket(100, 100), sender,
                                       sender_socket, envelope, node_mesh=a)
            await asyncio.wait_for(b.hub.sessions[target]["outbound_queue"].join(), 1)
            assert target_socket.messages[-1]["payload"] == payload
            assert sender_socket.messages[-1]["payload"]["delivered"] is True
            assert not await a.v3.forward(ROUTE, target, envelope)
            await b.v3.remove(ROUTE, target)
            assert a.v3.remote_descriptor(ROUTE, target) is None
        finally:
            await shutdown(a, b)
    asyncio.run(check())


def test_signed_v3_discovery_correlation_capability_does_not_change_v2_contract():
    for advertised in (True, False):
        trust = NodeTrust(Config(node_id="discovery-correlation", advertise_v3=advertised))
        manifest = trust.manifest_v3()
        assert trust.verify_signed_object(manifest)
        assert manifest["payload"]["capabilities"]["discoveryResponseCorrelationVersion"] == int(advertised)
        assert "discoveryResponseCorrelationVersion" not in trust.manifest()["payload"].get("capabilities", {})


def test_pinned_descriptor_rejects_cross_root_wrong_epoch_and_identity_substitution():
    async def check():
        a, b = fleet()
        try:
            target, _, _, _ = session(b)
            wrapper = b.v3._descriptor(ROUTE, target)
            assert a.v3._verified(wrapper, route_tag=ROUTE, origin=b.config.node_id)
            for field, value in (("networkRootId", "independent-network"), ("membershipEpoch", 999)):
                invalid = deepcopy(wrapper)
                invalid["descriptor"]["payload"][field] = value
                invalid["descriptor"] = b.trust.sign_object(invalid["descriptor"]["payload"])
                assert a.v3._verified(invalid) is None
            invalid = deepcopy(wrapper)
            invalid["descriptor"]["payload"]["peer"]["identityKeyId"] = "0" * 64
            invalid["descriptor"] = b.trust.sign_object(invalid["descriptor"]["payload"])
            assert a.v3._verified(invalid) is None
            assert a.v3._verified(wrapper, route_tag="d" * 64) is None
            assert a.v3._verified(wrapper, origin="unapproved-operator") is None
        finally:
            await shutdown(a, b)
    asyncio.run(check())


def test_forwarded_rendezvous_checks_route_expiry_and_original_browser_signature():
    async def check():
        a, b = fleet()
        try:
            sender, private, public, _ = session(a)
            target, _, target_public, _ = session(b)
            assert await a.v3.register(ROUTE, sender)
            assert await b.v3.register(ROUTE, target)
            original = _rendezvous_payload(private, public, sender, target, target_public, ROUTE, "bound-message")
            for field, value, resign in (("routeTag", "d" * 64, True), ("expiresAt", int(time.time()) - 30, True),
                                          ("ciphertextHex", "aa" * 48, False)):
                payload = {**original, field: value}
                if resign:
                    payload["signatureHex"] = _sign(private, canonical_json_bytes({key: val for key, val in payload.items() if key != "signatureHex"}))
                envelope = {"protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "RENDEZVOUS", "id": "invalid", "payload": payload}
                assert not await a.v3.forward(ROUTE, target, envelope)
            assert b.hub.sessions[target]["outbound_queue"].empty()
        finally:
            await shutdown(a, b)
    asyncio.run(check())


def test_descriptor_capacity_is_shared_with_existing_v2_and_cleanup_is_bounded():
    async def check():
        a, b = fleet(node_mesh_max_route_descriptors=128)
        try:
            a._route_descriptor_count = 127
            sender, _, _, _ = session(a)
            assert await a.v3.register(ROUTE, sender)
            second, _, _, _ = session(a)
            assert not await a.v3.register(ROUTE, second)
            assert len(a.v3.records) == 1
            await a.v3.remove(ROUTE, sender)
            a._route_descriptor_count = 128
            assert not await a.v3.register(ROUTE, second)
            a._route_descriptor_count = 0
            assert await a.v3.register(ROUTE, second)
        finally:
            await shutdown(a, b)
        assert not a.v3.records and not a.v3.pending
    asyncio.run(check())
