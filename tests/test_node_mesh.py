# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

import asyncio
import json
import random
import time
from unittest.mock import patch

from app.config import Config
from app.hub import Hub
from app.metrics import Metrics
from app.node_mesh import NodeMesh, TrustedNode
from app import node_mesh as node_mesh_module
from app.trust import NodeTrust


class _Socket:
    def __init__(self):
        self.messages = []

    async def send(self, value):
        self.messages.append(json.loads(value))

    async def close(self):
        self.closed = True
        return None


def _mesh(node_id: str):
    trusted = [value for value in [
        {"nodeId": "node-a", "url": "wss://a.example/v2/node", "serverKeyPin": "a" * 64},
        {"nodeId": "node-b", "url": "wss://b.example/v2/node", "serverKeyPin": "b" * 64},
        {"nodeId": "node-c", "url": "wss://c.example/v2/node", "serverKeyPin": "c" * 64},
    ] if value["nodeId"] != node_id]
    config = Config(
        node_id=node_id,
        trusted_nodes_json=json.dumps(trusted),
        node_mesh_enabled=True,
        node_mesh_require_mtls=False,
        node_mesh_replica_count=2,
        node_mesh_suspicion_seconds=0.0,
    )
    metrics = Metrics()
    return NodeMesh(config, Hub(config, metrics), NodeTrust(config), metrics)


def test_rendezvous_route_owners_are_deterministic_and_replicated():
    mesh = _mesh("node-a")
    mesh.connections = {"node-b": object(), "node-c": object()}
    first = mesh.owners_for("a" * 64)
    second = mesh.owners_for("a" * 64)
    assert first == second
    assert len(first) == 2
    assert set(first).issubset({"node-a", "node-b", "node-c"})


def test_rendezvous_ownership_rehashes_only_after_quorum_confirms_loss():
    async def run():
        mesh = _mesh("node-a")
        mesh.connections = {"node-b": object(), "node-c": object()}
        before = mesh.owners_for("b" * 64)
        mesh.connections.pop("node-b")
        mesh._peer_views["node-c"] = (
            mesh.config.node_mesh_membership_epoch, {"node-a", "node-c"}, time.monotonic(),
        )
        await mesh._reconcile_membership()
        return mesh, before, mesh.owners_for("b" * 64)

    mesh, before, after = asyncio.run(run())
    assert "node-b" not in after
    assert after == mesh.owners_for("b" * 64)
    assert set(after) == {"node-a", "node-c"}
    assert before != after or "node-b" not in before


def test_only_lexicographically_lower_node_initiates_each_pair():
    mesh = _mesh("node-b")
    assert [node.node_id for node in mesh.trusted.values() if mesh.config.node_id < node.node_id] == ["node-c"]


def test_duplicate_authenticated_node_connection_is_rejected_without_overwrite():
    async def run():
        mesh = _mesh("node-a")
        original = _Socket()
        duplicate = _Socket()
        assert await mesh._claim_connection("node-b", original) is True
        assert await mesh._claim_connection("node-b", duplicate) is False
        return mesh, original, duplicate

    mesh, original, duplicate = asyncio.run(run())
    assert mesh.connections["node-b"] is original
    assert getattr(original, "closed", False) is False
    assert duplicate.closed is True


def test_node_loss_re_registers_local_routes_on_new_replica():
    async def run():
        mesh = _mesh("node-a")
        socket_b = _Socket()
        socket_c = _Socket()
        mesh.connections = {"node-b": socket_b, "node-c": socket_c}
        session_id = mesh.hub.create_session(_Socket())
        mesh.hub.set_v2_identity(session_id, "04" + "22" * 64, "04" + "11" * 64)
        mesh.hub.sessions[session_id]["proven"] = True
        mesh.hub.attach_route(session_id, "d" * 64)
        mesh.connections.pop("node-b")
        mesh._peer_views["node-c"] = (
            mesh.config.node_mesh_membership_epoch, {"node-a", "node-c"}, time.monotonic(),
        )
        await mesh._topology_changed()
        return socket_c.messages

    messages = asyncio.run(run())
    registrations = [message for message in messages if message["type"] == "ROUTE_REGISTER"]
    assert registrations
    assert registrations[-1]["payload"]["routeTag"] == "d" * 64


def test_node_manifest_must_match_the_pinned_network_root_reference():
    remote_config = Config(node_id="node-b", network_root_id="root-b")
    remote_trust = NodeTrust(remote_config)
    trusted = json.dumps([{
        "nodeId": "node-b",
        "url": "wss://b.example/v2/node",
        "serverKeyPin": remote_trust.key_id,
    }])
    local_config = Config(
        node_id="node-a",
        network_root_id="root-a",
        trusted_nodes_json=trusted,
        node_mesh_require_mtls=False,
    )
    metrics = Metrics()
    mesh = NodeMesh(local_config, Hub(local_config, metrics), NodeTrust(local_config), metrics)
    remote_metrics = Metrics()
    remote = NodeMesh(
        remote_config,
        Hub(remote_config, remote_metrics),
        remote_trust,
        remote_metrics,
    )
    challenge = b"c" * 32
    assert mesh._authenticate_hello(
        remote._hello_message(challenge, local_config.node_id, b"r" * 32),
        challenge,
    ) is None


def test_node_hello_rejects_manifest_replay_wrong_key_and_wrong_certificate():
    remote_config = Config(node_id="node-a", network_root_id="shared-root")
    remote_metrics = Metrics()
    remote = NodeMesh(
        remote_config,
        Hub(remote_config, remote_metrics),
        NodeTrust(remote_config),
        remote_metrics,
    )
    certificate_pin = "1" * 64
    local_config = Config(
        node_id="node-b",
        network_root_id="shared-root",
        trusted_nodes_json=json.dumps([{
            "nodeId": "node-a",
            "url": "wss://a.example/v2/node",
            "serverKeyPin": remote.trust.key_id,
            "clientCertificateSha256": certificate_pin,
        }]),
    )
    local_metrics = Metrics()
    local = NodeMesh(
        local_config,
        Hub(local_config, local_metrics),
        NodeTrust(local_config),
        local_metrics,
    )
    challenge = b"a" * 32
    next_challenge = b"b" * 32
    hello = remote._hello_message(challenge, local_config.node_id, next_challenge)
    authenticate = lambda message, expected=challenge, certificate=certificate_pin: local._authenticate_hello(
        message,
        expected,
        client_certificate_sha256=certificate,
        require_client_certificate=True,
    )

    assert authenticate(hello) == (remote_config.node_id, next_challenge)
    assert authenticate({**hello, "payload": {"manifest": hello["payload"]["manifest"]}}) is None
    assert authenticate(hello, b"z" * 32) is None
    assert authenticate(hello, certificate="2" * 64) is None

    attacker = NodeTrust(Config(node_id="node-c", network_root_id="shared-root"))
    wrong_key_hello = {
        **hello,
        "payload": {
            **hello["payload"],
            "proof": attacker.sign_object(hello["payload"]["proof"]["payload"]),
        },
    }
    assert authenticate(wrong_key_hello) is None


def test_node_hello_proof_is_bound_to_the_intended_peer_and_manifest():
    remote, local = _mesh("node-a"), _mesh("node-b")
    local.trusted[remote.config.node_id] = TrustedNode(
        remote.config.node_id,
        "wss://a.example/v2/node",
        remote.trust.key_id,
    )
    challenge = b"p" * 32
    wrong_peer = remote._hello_message(challenge, "node-c", b"n" * 32)
    assert local._authenticate_hello(wrong_peer, challenge) is None

    valid = remote._hello_message(challenge, local.config.node_id, b"n" * 32)
    valid["payload"]["manifest"] = remote.trust.manifest(now=int(time.time()) - 1)
    assert local._authenticate_hello(valid, challenge) is None


def test_excessive_node_clock_skew_is_rejected_and_exposed_to_readiness_metrics():
    async def run():
        mesh = _mesh("node-a")
        message = mesh._message("NODE_STATE", {
            "nodeId": "node-b",
            "membershipEpoch": mesh.config.node_mesh_membership_epoch,
            "incarnation": "incarnation-b",
            "connectedNodeIds": ["node-a", "node-b"],
            "sentAt": int(time.time()) - 600,
        })
        await mesh._handle_message("node-b", _Socket(), message)
        return mesh

    mesh = asyncio.run(run())
    snapshot = mesh.metrics.snapshot()
    assert "node-b" not in mesh._peer_views
    assert snapshot["counters"]["node_mesh_clock_skew_rejections"] == 1
    assert snapshot["gauges"]["node_mesh_clock_skew_seconds"] >= 590


def test_enabled_mesh_requires_complete_mtls_configuration():
    mesh = _mesh("node-a")
    mesh.config = Config(
        node_id="node-a",
        node_mesh_enabled=True,
        node_mesh_require_mtls=True,
        node_mesh_proxy_token="p" * 32,
        trusted_nodes_json=json.dumps([{
            "nodeId": "node-b", "url": "wss://b.example/v2/node", "serverKeyPin": "b" * 64,
        }]),
    )
    try:
        asyncio.run(mesh.start())
        assert False, "expected mTLS configuration failure"
    except RuntimeError as error:
        assert "PARTICLE_NODE_MESH_" in str(error)


def test_enabled_mesh_requires_proxy_attestation_secret_with_mtls_files():
    mesh = _mesh("node-a")
    mesh.config = Config(
        node_id="node-a",
        node_mesh_enabled=True,
        node_mesh_require_mtls=True,
        node_mesh_ca_file="ca.pem",
        node_mesh_cert_file="client.pem",
        node_mesh_key_file="client-key.pem",
        trusted_nodes_json=json.dumps([{
            "nodeId": "node-b", "url": "wss://b.example/v2/node", "serverKeyPin": "b" * 64,
        }]),
    )
    try:
        asyncio.run(mesh.start())
        assert False, "expected proxy attestation configuration failure"
    except RuntimeError as error:
        assert "PARTICLE_NODE_MESH_PROXY_TOKEN" in str(error)


def test_enabled_mtls_mesh_requires_a_certificate_pin_for_every_peer():
    config = Config(
        node_id="node-a",
        node_mesh_enabled=True,
        node_mesh_require_mtls=True,
        node_mesh_proxy_token="p" * 32,
        node_mesh_ca_file="ca.pem",
        node_mesh_cert_file="client.pem",
        node_mesh_key_file="client-key.pem",
        trusted_nodes_json=json.dumps([{
            "nodeId": "node-b", "url": "wss://b.example/v2/node", "serverKeyPin": "b" * 64,
        }]),
    )
    mesh = NodeMesh(config, Hub(config), NodeTrust(config), Metrics())
    try:
        asyncio.run(mesh.start())
        assert False, "expected client-certificate pin configuration failure"
    except RuntimeError as error:
        assert "clientCertificateSha256" in str(error)


def test_remote_route_descriptor_registry_has_a_hard_capacity():
    mesh = _mesh("node-a")
    mesh.config = Config(
        node_id="node-a", node_mesh_require_mtls=False, node_mesh_max_route_descriptors=128,
    )
    for index in range(129):
        mesh._apply_route_message("ROUTE_REGISTER", f"{index:064x}", {
            "sessionId": f"session-{index}",
            "nodeId": "node-b",
            "identityKeyHex": "04" + "11" * 64,
            "encryptionKeyHex": "04" + "22" * 64,
            "keyId": "a" * 64,
            "expiresAt": int(time.time()) + 60,
        })
    assert mesh._route_descriptor_count == 128
    assert sum(len(route) for route in mesh._route_registry.values()) == 128
    assert mesh.metrics.snapshot()["counters"]["node_mesh_descriptor_capacity_rejections"] == 1


def test_remote_descriptors_cannot_outlive_a_lease_or_collide_with_local_sessions():
    mesh = _mesh("node-a")
    local_session = mesh.hub.create_session(_Socket())
    base = {
        "nodeId": "node-b",
        "encryptionKeyHex": "04" + "22" * 64,
        "keyId": "a" * 64,
    }
    mesh._apply_route_message("ROUTE_REGISTER", "a" * 64, {
        **base,
        "sessionId": "far-future",
        "expiresAt": int(time.time() + mesh.config.route_lease_seconds + 3600),
    })
    mesh._apply_route_message("ROUTE_REGISTER", "b" * 64, {
        **base,
        "sessionId": local_session,
        "expiresAt": int(time.time() + 60),
    })
    assert mesh._route_descriptor_count == 0
    assert not mesh._route_registry
    assert mesh.metrics.snapshot()["counters"]["node_mesh_descriptor_identity_rejections"] == 2


def test_descriptor_cache_rejects_cross_node_session_reassignment():
    mesh = _mesh("node-a")
    first = {
        "sessionId": "shared-session",
        "nodeId": "node-b",
        "encryptionKeyHex": "04" + "22" * 64,
        "keyId": "a" * 64,
        "expiresAt": int(time.time() + 60),
    }
    assert mesh._cache_descriptor(first) is True
    assert mesh._cache_descriptor({**first, "nodeId": "node-c"}) is False
    assert mesh._session_nodes["shared-session"] == "node-b"


def test_stop_cancels_pending_work_and_clears_ephemeral_mesh_state():
    async def run():
        mesh = _mesh("node-a")
        pending_query = asyncio.get_running_loop().create_future()
        pending_ack = asyncio.get_running_loop().create_future()
        mesh._pending_queries["query"] = pending_query
        mesh._pending_acks["ack"] = pending_ack
        mesh._apply_route_message("ROUTE_REGISTER", "f" * 64, {
            "sessionId": "remote-session",
            "nodeId": "node-b",
            "identityKeyHex": "04" + "11" * 64,
            "encryptionKeyHex": "04" + "22" * 64,
            "keyId": "a" * 64,
            "expiresAt": int(time.time()) + 60,
        })
        await mesh.stop()
        return mesh, pending_query, pending_ack

    mesh, pending_query, pending_ack = asyncio.run(run())
    assert pending_query.cancelled() and pending_ack.cancelled()
    assert not mesh._pending_queries and not mesh._pending_acks
    assert not mesh._route_registry and mesh._route_descriptor_count == 0
    assert not mesh._session_nodes and not mesh._descriptor_cache


def test_trusted_mesh_rejects_more_than_eight_total_nodes():
    trusted = [
        {"nodeId": f"node-{i}", "url": f"wss://{i}.example/v2/node", "serverKeyPin": f"{i:064x}"}
        for i in range(8)
    ]
    config = Config(node_id="local", trusted_nodes_json=json.dumps(trusted))
    try:
        NodeMesh(config, Hub(config), NodeTrust(config), Metrics())
        assert False, "expected configured node ceiling"
    except ValueError as error:
        assert "seven remote" in str(error)


def _reconnect_trace(draw, *, waits=9, successful_last=False):
    """Exercise the production reconnect loop without sockets or real sleeps."""
    async def run():
        mesh, remote = _mesh("node-a"), _mesh("node-b")
        node = TrustedNode("node-b", "wss://b.example/v2/node", remote.trust.key_id)
        mesh.trusted[node.node_id] = node
        offered, bounds, delays, connected = [], [], [], []
        socket = _Socket()
        server_challenge = b"s" * 32
        async def receive():
            if not socket.messages:
                return json.dumps(remote._challenge_message(server_challenge))
            response_challenge = bytes.fromhex(socket.messages[-1]["payload"]["challengeHex"])
            return json.dumps(remote._hello_message(response_challenge, mesh.config.node_id))
        socket.recv = receive
        class Connection:
            async def __aenter__(self):
                if not successful_last or len(offered) != waits: raise OSError("Controlled unavailable peer")
                return socket
            async def __aexit__(self, *_): return None
        def connect(url, **options):
            offered.append((url, options))
            return Connection()
        def uniform(low, high):
            bounds.append((low, high))
            return draw(low, high)
        async def sleep(delay):
            delays.append(delay)
            if len(delays) == waits: mesh._stopping = True
        async def connection_loop(node_id, websocket):
            connected.append((node_id, websocket))
        tls = object()
        try:
            with patch.object(node_mesh_module.websockets, "connect", connect), patch.object(random, "uniform", uniform), \
                 patch.object(node_mesh_module.asyncio, "sleep", sleep), patch.object(mesh, "_ssl_context", return_value=tls), \
                 patch.object(mesh, "_connection_loop", connection_loop):
                await mesh._connect_forever(node)
            assert all(url == node.url and options == {"ssl": tls, "max_size": mesh.config.max_frame_bytes,
                "max_queue": 16, "open_timeout": 10, "compression": None} for url, options in offered)
            return bounds, delays, len(offered), connected, mesh.metrics.counter_values(("node_mesh_connection_failures",))
        finally:
            await mesh.stop()
    return asyncio.run(run())


def test_reconnect_jitter_preserves_exponential_bounds_without_a_point_mass_at_the_cap():
    seeded = random.Random(3417)
    bounds, delays, offered, connected, metrics = _reconnect_trace(seeded.uniform)
    assert bounds == [(0.8, 1.2), (1.6, 2.4), (3.2, 4.8), (6.4, 9.6), (12.8, 19.2), *[(24.0, 30.0)] * 4]
    assert all(low <= delay <= high and 0 < delay <= 30 for delay, (low, high) in zip(delays, bounds))
    assert len(set(delays[5:])) == 4 and all(delay < 30 for delay in delays[5:])
    assert offered == len(delays) == 9 and not connected
    assert metrics["node_mesh_connection_failures"] == 9


def test_reconnect_jitter_inclusive_rng_edges_stay_positive_and_never_exceed_thirty_seconds():
    for fraction in (0, .5, 1):
        bounds, delays, *_ = _reconnect_trace(lambda low, high: low + (high - low) * fraction)
        assert len(bounds) == len(delays) == 9
        assert all(0 < value <= 30 and low <= value <= high for value, (low, high) in zip(delays, bounds))
        assert delays[-1] == 24 + 6 * fraction


def test_reconnect_jitter_resets_only_after_a_verified_peer_connection():
    bounds, delays, offered, connected, metrics = _reconnect_trace(lambda low, high: (low + high) / 2,
        waits=5, successful_last=True)
    assert bounds == [(0.8, 1.2), (1.6, 2.4), (3.2, 4.8), (6.4, 9.6), (0.8, 1.2)]
    assert delays == [1, 2, 4, 8, 1]
    assert offered == 5 and len(connected) == 1 and connected[0][0] == "node-b"
    assert metrics["node_mesh_connection_failures"] == 4


def test_stop_cancels_the_actual_capped_reconnect_sleep_without_another_attempt():
    async def run():
        mesh = _mesh("node-a"); entered, cancelled = asyncio.Event(), []
        attempts = []
        original_sleep = asyncio.sleep
        class Connection:
            async def __aenter__(self): raise OSError("Controlled unavailable peer")
            async def __aexit__(self, *_): return None
        def connect(*args, **kwargs): attempts.append(1); return Connection()
        async def sleep(delay):
            if delay < 24:
                await original_sleep(0)
                return
            entered.set()
            try: await original_sleep(delay)
            except asyncio.CancelledError: cancelled.append(True); raise
        with patch.object(node_mesh_module.websockets, "connect", connect), patch.object(random, "uniform", lambda low, high: high), \
             patch.object(node_mesh_module.asyncio, "sleep", sleep), patch.object(mesh, "_ssl_context", return_value=object()):
            task = asyncio.create_task(mesh._connect_forever(mesh.trusted["node-b"]))
            mesh._tasks.append(task)
            try:
                await asyncio.wait_for(entered.wait(), .5)
                assert len(attempts) == 6
                await asyncio.wait_for(mesh.stop(), .5)
                assert task.cancelled() and cancelled == [True] and len(attempts) == 6
            finally:
                await mesh.stop()
    asyncio.run(run())
