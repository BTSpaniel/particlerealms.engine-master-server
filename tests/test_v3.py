# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

import asyncio
import hashlib
import json
import time
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils as ec_utils
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.canonical import canonical_json_bytes
from app.config import Config
from app.main import create_app
from app.hub import Hub
from app.metrics import Metrics
from app.node_mesh import NodeMesh
from app.protocol import PROTOCOL_VERSIONS, ProtocolError, validate_v1_message, validate_v2_message, validate_v3_message
from app.trust import NodeTrust
from app.v3_atlas import ATLAS_FORMAT, AtlasValidationError, V3AtlasStore


def test_refused_route_reacquisition_requires_a_fresh_attach_after_refill(monkeypatch):
    from types import SimpleNamespace
    from app import rate_limits
    from app.v3 import _handle_v3_message

    clock = [100.0]
    monkeypatch.setattr(rate_limits, "time", SimpleNamespace(monotonic=lambda: clock[0]))

    class Reply:
        async def send_text(self, wire):
            self.frame = json.loads(wire)

        async def send_json(self, frame):
            self.frame = frame

    async def exercise():
        config, socket = Config(), Reply()
        hub = Hub(config)
        session = hub.create_session(socket)
        route, device = "a" * 64, "b" * 64
        hub.sessions[session].update(proven=True, protocol_version=3, identity_key_id=device)

        async def send(kind, request, route_tag=route):
            await _handle_v3_message(hub, config, None, hub.metrics, hub.global_message_limiter,
                                     session, socket, {"id": request, "type": kind, "payload": {"routeTag": route_tag}})
            assert socket.frame["inReplyTo"] == request
            return socket.frame

        # Four standard admissions plus two bounded reentries. A discounted
        # seat cannot create its own replacement credit on detach.
        for attempt in range(6):
            assert (await send("ATTACH_ROUTE", f"attach-{attempt}"))["payload"]["ok"] is True
            assert hub.has_v3_key_hash_on_route(device, route)
            await send("DETACH_ROUTE", f"detach-{attempt}")
        refused = await send("ATTACH_ROUTE", "reattach")
        assert (refused["type"], refused["code"]) == ("ERROR", "rate-limited")
        assert not hub.has_v3_key_hash_on_route(device, route)
        clock[0] += 15
        # HTTP lease retries check this predicate but cannot create a route.
        assert not hub.has_v3_key_hash_on_route(device, route)
        assert (await send("ATTACH_ROUTE", "fresh-reattach"))["payload"]["ok"] is True
        assert hub.has_v3_key_hash_on_route(device, route)
        assert hub.metrics.counter_values(("v3_attach_attempts", "v3_attach_accepted", "v3_attach_rate_rejections")) == {
            "v3_attach_attempts": 8, "v3_attach_accepted": 7, "v3_attach_rate_rejections": 1}
        assert hub.metrics.counter_values(("v3_attach_reentry_accepted",))["v3_attach_reentry_accepted"] == 2

        # A 60-second cadence preserves four live 90-second grants under the
        # existing attach quota.
        session = hub.create_session(socket)
        hub.sessions[session].update(proven=True, protocol_version=3, identity_key_id=device)
        routes = [str(index) * 64 for index in range(4)]
        for renewal in range(4):
            if renewal:
                clock[0] += 60
            for index, tag in enumerate(routes):
                response = await send("ATTACH_ROUTE", f"renew-{renewal}-{index}", tag)
                assert response["payload"] == {"routeTag": tag, "ok": True, "leaseSeconds": 90.0}
                assert hub.has_v3_key_hash_on_route(device, tag)
            # Renewals do not remove routes or create replacement sessions.
            assert set(hub.sessions[session]["routes"]) == set(routes)
            assert len(hub.sessions) == 2

        # A classified rate denial happens before attach/detach mutation. An
        # existing route retains its original expiry, not a renewed grant.
        session = hub.create_session(socket)
        hub.sessions[session].update(proven=True, protocol_version=3, identity_key_id=device)
        for index, tag in enumerate(routes):
            await send("ATTACH_ROUTE", f"original-{index}", tag)
        original_expiries = {tag: hub.routes[tag][session] for tag in routes}
        clock[0] += 30
        for index, tag in enumerate(routes):
            response = await send("ATTACH_ROUTE", f"early-renew-{index}", tag)
            if index < 2:
                assert response["payload"]["ok"] is True
            else:
                assert (response["type"], response["code"]) == ("ERROR", "rate-limited")
                assert hub.routes[tag][session] == original_expiries[tag]
            assert hub.has_v3_key_hash_on_route(device, tag)
        assert set(hub.sessions[session]["routes"]) == set(routes)

    asyncio.run(exercise())


def _identity():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint,
    )
    return private_key, public_raw


def _sign(private_key, message: bytes) -> str:
    der = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = ec_utils.decode_dss_signature(der)
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def test_v3_handler_counts_only_verified_sessions_and_authenticated_attach():
    from app.metrics import Metrics
    from app.v3 import _handle_v3_message

    class Reply:
        async def send_text(self, wire):
            self.frame = json.loads(wire)

        async def send_json(self, frame):
            self.frame = frame

    async def exercise():
        config, socket = Config(), Reply()
        hub = Hub(config, Metrics())
        private, public = _identity()
        session = hub.create_session(socket)
        hub.sessions[session].update(protocol_version=3, public_key_raw=public, challenge=b"owned-counter-challenge")

        async def send(kind, payload):
            await _handle_v3_message(hub, config, None, hub.metrics, hub.global_message_limiter,
                                     session, socket, {"id": "counter", "type": kind, "payload": payload})
            return socket.frame

        assert (await send("ATTACH_ROUTE", {"routeTag": "a" * 64}))["code"] == "not-proven"
        assert hub.metrics.counter_values(("v3_attach_attempts",)) == {"v3_attach_attempts": None}
        assert (await send("PROVE", {"signatureHex": _sign(private, b"wrong-challenge")}))["code"] == "prove-failed"
        assert hub.metrics.counter_values(("v3_proof_successes",)) == {"v3_proof_successes": None}
        assert (await send("PROVE", {"signatureHex": _sign(private, b"owned-counter-challenge")}))["type"] == "SESSION_READY"
        assert (await send("PROVE", {"signatureHex": _sign(private, b"owned-counter-challenge")}))["code"] == "invalid-state"
        assert hub.metrics.counter_values(("v3_proof_successes",)) == {"v3_proof_successes": 1}

    asyncio.run(exercise())


def test_v3_admission_reuse_still_requires_each_fresh_session_proof_and_rejects_wrong_or_expired_credentials():
    from app.metrics import Metrics
    from app.trust import NodeTrust
    from app.v3 import _handle_v3_message

    class Reply:
        async def send_text(self, wire): self.frame = json.loads(wire)
        async def send_json(self, frame): self.frame = frame

    async def exercise():
        config, metrics = Config(), Metrics()
        hub, trust = Hub(config, metrics), NodeTrust(config)
        private, public = _identity()
        _, wrong_public = _identity()
        grant = trust.issue_admission_v3(public.hex(), 'reusable-owned-nonce', ['opaque-rendezvous'])
        previous_proof, challenges = None, set()
        for _ in range(3):
            socket = Reply()
            session = hub.create_session(socket)
            hub.sessions[session]['protocol_version'] = 3
            async def send(kind, payload):
                await _handle_v3_message(hub, config, trust, metrics, hub.global_message_limiter,
                    session, socket, {'id':'owned', 'type':kind, 'payload':payload})
                return socket.frame
            reply = await send('HELLO', {'identityKeyHex':public.hex(), 'encryptionKeyHex':wrong_public.hex(), 'grant':grant})
            assert reply['type'] == 'CHALLENGE'
            challenge = bytes.fromhex(reply['payload']['challengeHex'])
            assert challenge not in challenges
            challenges.add(challenge)
            if previous_proof is not None:
                assert (await send('PROVE', {'signatureHex':previous_proof}))['code'] == 'prove-failed'
                assert hub.sessions[session]['proven'] is False
            previous_proof = _sign(private, challenge)
            assert (await send('PROVE', {'signatureHex':previous_proof}))['type'] == 'SESSION_READY'
            hub.remove_session(session)
        for credential, identity in ((grant, wrong_public),
                (trust.issue_admission_v3(public.hex(), 'expired-owned-nonce', ['opaque-rendezvous'], now=int(time.time())-10000), public),
                (NodeTrust(config).issue_admission_v3(public.hex(), 'wrong-issuer-key-nonce', ['opaque-rendezvous']), public)):
            socket = Reply()
            session = hub.create_session(socket)
            hub.sessions[session]['protocol_version'] = 3
            await _handle_v3_message(hub, config, trust, metrics, hub.global_message_limiter,
                session, socket, {'id':'refused','type':'HELLO','payload':{
                    'identityKeyHex':identity.hex(),'encryptionKeyHex':wrong_public.hex(),'grant':credential}})
            assert socket.frame['code'] == 'bad-grant'
            assert hub.sessions[session]['proven'] is False

    asyncio.run(exercise())


def _admit_v3(client: TestClient, app, public_raw: bytes, capabilities=None):
    capabilities = capabilities or ["opaque-rendezvous"]
    manifest = client.get("/v3/manifest")
    assert manifest.status_code == 200
    manifest_hash = app.state.trust.manifest_hash(manifest.json())
    response = client.post("/v3/admission", json={
        "publicKeyHex": public_raw.hex(),
        "nonce": "0123456789abcdef",
        "protocol": PROTOCOL_VERSIONS["SESSION_V3"],
        "capabilities": capabilities,
        "manifestHash": manifest_hash,
    })
    assert response.status_code == 200, response.text
    return response.json()["grant"]


def _prove_v3(client: TestClient, app, websocket, private_key, public_raw):
    grant = _admit_v3(client, app, public_raw)
    websocket.send_json({
        "protocol": PROTOCOL_VERSIONS["SESSION_V3"], "type": "HELLO", "id": "hello",
        "payload": {
            "grant": grant,
            "identityKeyHex": public_raw.hex(),
            "encryptionKeyHex": public_raw.hex(),
        },
    })
    challenge = websocket.receive_json()
    assert challenge["type"] == "CHALLENGE"
    websocket.send_json({
        "protocol": PROTOCOL_VERSIONS["SESSION_V3"], "type": "PROVE", "id": "prove",
        "payload": {"signatureHex": _sign(private_key, bytes.fromhex(challenge["payload"]["challengeHex"]))},
    })
    ready = websocket.receive_json()
    assert ready["type"] == "SESSION_READY"
    return ready["payload"]["sessionId"]


@pytest.mark.parametrize("mode", ["same-route", "other-session", "expired", "duplicate-detach",
                                  "live-renewal", "session-capacity", "federation-capacity"])
def test_v3_authenticated_route_reentry_is_scoped_bounded_and_readmitted(mode, monkeypatch):
    from app import v3
    config = Config(advertise_v3=True, node_mesh_enabled=True, max_routes_per_session=4,
                    node_mesh_proxy_token="fixture-reentry-test-" * 2)
    app = create_app(config)
    hub, mesh = app.state.hub, app.state.node_mesh
    key, public = _identity()
    tags = [f"{i:064x}" for i in range(6)]
    known, fresh = tags[3:5]

    def request(ws, kind, tag):
        ws.send_json({"protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": kind,
                      "id": "scope-check", "payload": {"routeTag": tag}})
        reply = ws.receive_json()
        assert reply["inReplyTo"] == "scope-check"
        return reply

    with TestClient(app) as client, client.websocket_connect("/v3/ws") as ws:
        assert request(ws, "DETACH_ROUTE", known)["code"] == "not-proven"
        sid = _prove_v3(client, app, ws, key, public)
        for tag in tags[:4]:
            assert request(ws, "ATTACH_ROUTE", tag)["payload"]["ok"] is True
        if mode == "live-renewal":
            assert request(ws, "ATTACH_ROUTE", known)["code"] == "rate-limited"
            assert hub.route_attachment_is_live(sid, known)
            return
        if mode == "duplicate-detach":
            request(ws, "DETACH_ROUTE", fresh)
            request(ws, "DETACH_ROUTE", fresh)
            assert request(ws, "ATTACH_ROUTE", fresh)["code"] == "rate-limited"
            return
        assert request(ws, "DETACH_ROUTE", known)["payload"]["ok"] is True
        assert not hub.route_attachment_is_live(sid, known) and (known, sid) not in mesh.v3.records
        assert request(ws, "ATTACH_ROUTE", fresh)["code"] == "rate-limited"
        if mode == "other-session":
            with client.websocket_connect("/v3/ws") as other:
                other_sid = _prove_v3(client, app, other, key, public)
                for tag in [tags[0], tags[1], tags[2], fresh]:
                    assert request(other, "ATTACH_ROUTE", tag)["payload"]["ok"] is True
                assert request(other, "ATTACH_ROUTE", known)["code"] == "rate-limited"
                assert not hub.route_attachment_is_live(other_sid, known)
            return
        if mode == "expired":
            clock = time.monotonic() + 16
            monkeypatch.setattr(v3, "time", SimpleNamespace(monotonic=lambda: clock, time=time.time))
            request(ws, "DETACH_ROUTE", known)
            assert request(ws, "ATTACH_ROUTE", known)["code"] == "rate-limited"
            return
        if mode == "session-capacity":
            hub.attach_route(sid, fresh)
            assert request(ws, "ATTACH_ROUTE", known)["code"] == "too-many-routes"
            assert not hub.route_attachment_is_live(sid, known) and (known, sid) not in mesh.v3.records
            hub.detach_route(sid, fresh)
        if mode == "federation-capacity":
            monkeypatch.setattr(mesh, "_route_descriptor_count", config.node_mesh_max_route_descriptors)
            assert request(ws, "ATTACH_ROUTE", known)["code"] == "capacity"
            assert not hub.route_attachment_is_live(sid, known) and (known, sid) not in mesh.v3.records
            monkeypatch.setattr(mesh, "_route_descriptor_count", 0)
        # A fresh real registration and correlated ACK are required even when
        # the original socket/route qualifies for the separate reentry budget.
        assert request(ws, "ATTACH_ROUTE", known)["payload"] == {
            "routeTag": known, "ok": True, "leaseSeconds": config.route_lease_seconds}
        assert hub.route_attachment_is_live(sid, known) and (known, sid) in mesh.v3.records
        assert request(ws, "DETACH_ROUTE", known)["payload"]["ok"] is True
        assert request(ws, "ATTACH_ROUTE", known)["code"] == "rate-limited"
        assert hub.metrics.counter_values(("v3_attach_reentry_accepted",))["v3_attach_reentry_accepted"] == 1


def _atlas_record(
    private_key, public_raw: bytes, scope_tag: str, now: int, ciphertext_bytes: int = 64,
) -> dict:
    body = {
        "format": ATLAS_FORMAT,
        "scopeTag": scope_tag,
        "issuedAt": now,
        "expiresAt": now + 60,
        "issuerKeyId": hashlib.sha256(public_raw).hexdigest(),
        "issuerPublicKeyHex": public_raw.hex(),
        "ciphertextHex": "a5" * ciphertext_bytes,
    }
    advertisement_id = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
    signed = {**body, "advertisementId": advertisement_id}
    return {**signed, "signatureHex": _sign(private_key, canonical_json_bytes(signed))}


class _MeshSocket:
    def __init__(self):
        self.messages = []

    async def send(self, value):
        self.messages.append(json.loads(value))

    async def close(self):
        return None


def _rendezvous_payload(private_key, public_raw, sender_id, target_id, target_public, route_tag, message_id):
    payload = {
        "routeTag": route_tag,
        "fromSessionId": sender_id,
        "toSessionId": target_id,
        "messageId": message_id,
        "sequence": 1,
        "expiresAt": int(time.time()) + 30,
        "senderKeyId": hashlib.sha256(public_raw).hexdigest(),
        "senderIdentityKeyHex": public_raw.hex(),
        "keyId": hashlib.sha256(target_public).hexdigest(),
        "encHex": public_raw.hex(),
        "ciphertextHex": "7f" * 48,
    }
    return {**payload, "signatureHex": _sign(private_key, canonical_json_bytes(payload))}


def test_v3_is_enabled_by_default_and_v1_v2_remain_advertised():
    app = create_app(Config())
    with TestClient(app) as client:
        assert client.get("/v3/manifest").status_code == 200
        status = client.get("/status").json()
        assert status["v3Advertised"] is True
        assert "particle-session/2" in status["protocols"]
        assert "particle-session/3" in status["protocols"]


def test_signed_v3_manifest_admission_and_manifest_binding():
    app = create_app(Config(advertise_v3=True, node_mesh_enabled=False))
    with TestClient(app) as client:
        manifest = client.get("/v3/manifest").json()
        assert app.state.trust.verify_signed_object(manifest)
        payload = manifest["payload"]
        assert payload["format"] == "particle-node-manifest/3"
        assert payload["capabilities"]["stateless"] is True
        assert payload["capabilities"]["persistentRealmState"] is False
        assert payload["capabilities"]["downgradePolicy"] == "fail-closed-after-v3-advertisement"
        assert payload["capabilities"]["discoveryExactLocalSessionVersion"] == 1
        _, public_raw = _identity()
        stale = client.post("/v3/admission", json={
            "publicKeyHex": public_raw.hex(), "nonce": "0123456789abcdef",
            "protocol": PROTOCOL_VERSIONS["SESSION_V3"], "capabilities": ["opaque-rendezvous"],
            "manifestHash": "0" * 64,
        })
        assert stale.status_code == 409
        grant = _admit_v3(client, app, public_raw)
        assert app.state.trust.verify_admission_v3(grant, public_raw.hex(), "opaque-rendezvous")


def test_exact_session_discovery_envelope_requires_a_v3_correlated_target():
    payload = {"routeTag": "b" * 64, "targetSessionId": "a" * 32}
    frame = {"protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "DISCOVER", "id": "exact", "payload": payload}
    validate_v3_message(frame)
    for target in (None, "A" * 32, "g" * 32, "a" * 31, "a" * 33):
        with pytest.raises(ProtocolError):
            validate_v3_message({**frame, "payload": {**payload, "targetSessionId": target}})
    with pytest.raises(ProtocolError, match="requires a message id"):
        validate_v3_message({**frame, "id": None})
    with pytest.raises(ProtocolError):
        validate_v3_message({**frame, "payload": {**payload, "extra": True}})
    with pytest.raises(ProtocolError):
        validate_v2_message({**frame, "protocol": PROTOCOL_VERSIONS["ROUTE_V2"]})
    with pytest.raises(ProtocolError):
        validate_v1_message({**frame, "protocol": PROTOCOL_VERSIONS["ROUTE"],
                             "payload": {"routeId": "route", "targetSessionId": "a" * 32}})


def test_v3_exact_discovery_finds_a_live_target_outside_four_ordinary_windows(monkeypatch):
    app = create_app(Config(advertise_v3=True, node_mesh_enabled=False, max_fanout=16))
    hub = app.state.hub
    requester_key, requester_public = _identity()
    target_key, target_public = _identity()
    route, other_route = "b" * 64, "c" * 64
    ordinary = {"protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "DISCOVER",
                "id": "ordinary", "payload": {"routeTag": route}}

    def attach(socket, route_tag):
        socket.send_json({**ordinary, "type": "ATTACH_ROUTE", "payload": {"routeTag": route_tag}})
        assert socket.receive_json()["payload"]["ok"] is True

    def exact(socket, target):
        socket.send_json({**ordinary, "id": "exact", "payload": {"routeTag": route, "targetSessionId": target}})
        response = socket.receive_json()
        assert response["inReplyTo"] == "exact"
        if response["type"] == "PEERS":
            assert set(response["payload"]) == {"routeTag", "targetSessionId", "peers"}
            assert response["payload"]["routeTag"] == route
            assert response["payload"]["targetSessionId"] == target
        return response

    with TestClient(app) as client:
        with client.websocket_connect("/v3/ws") as requester_ws, client.websocket_connect("/v3/ws") as target_ws:
            target = _prove_v3(client, app, target_ws, target_key, target_public)
            assert exact(requester_ws, target)["code"] == "not-proven"
            requester = _prove_v3(client, app, requester_ws, requester_key, requester_public)
            assert exact(requester_ws, target)["code"] == "not-attached"
            attach(requester_ws, route)
            attach(target_ws, other_route)
            assert exact(requester_ws, target)["payload"]["peers"] == []
            attach(target_ws, route)

            ordinary_candidates = [hub.create_session(SimpleNamespace()) for _ in range(90)]
            for candidate in ordinary_candidates:
                hub.sessions[candidate].update({key: hub.sessions[target][key] for key in (
                    "proven", "protocol_version", "identity_key_hex", "identity_key_id", "encryption_key_hex", "encryption_key_id",
                )})
                hub.attach_route(candidate, route)
            ordered = sorted([target, *ordinary_candidates])
            hub.sessions[requester]["discovery_cursors"][route] = (ordered.index(target) + 1) % len(ordered)
            for _ in range(4):
                requester_ws.send_json(ordinary)
                response = requester_ws.receive_json()
                assert response["inReplyTo"] == "ordinary"
                assert set(response["payload"]) == {"routeTag", "peers"}
                peers = response["payload"]["peers"]
                assert len(peers) == 16 and target not in {peer["sessionId"] for peer in peers}

            def reject_roster_scan(*args):
                pytest.fail("exact local discovery must not enumerate the route")

            monkeypatch.setattr(hub, "v3_route_peer_descriptors", reject_roster_scan)
            cursor = hub.sessions[requester]["discovery_cursors"][route]
            assert exact(requester_ws, target)["payload"]["peers"] == [hub.v3_peer_descriptor(target)]
            assert hub.sessions[requester]["discovery_cursors"][route] == cursor
            assert exact(requester_ws, "0" * 32)["payload"]["peers"] == []
            assert exact(requester_ws, requester)["payload"]["peers"] == []
            hub.sessions[target]["proven"] = False
            assert exact(requester_ws, target)["payload"]["peers"] == []
            hub.sessions[target]["proven"] = True
            hub.sessions[target]["protocol_version"] = 2
            assert exact(requester_ws, target)["payload"]["peers"] == []
            hub.sessions[target]["protocol_version"] = 3
            hub.routes[route][target] = time.monotonic() - 1
            assert exact(requester_ws, target)["payload"]["peers"] == []
            hub.routes[route][requester] = time.monotonic() - 1
            assert route in hub.sessions[requester]["routes"]
            assert exact(requester_ws, target)["code"] == "not-attached"
            for candidate in ordinary_candidates:
                hub.remove_session(candidate)


def test_v3_ping_keeps_session_live_without_renewing_expired_discovery_route(monkeypatch):
    from app import hub as hub_module, rate_limits

    clock = [100.0]
    fake_time = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(hub_module, "time", fake_time)
    monkeypatch.setattr(rate_limits, "time", fake_time)
    app = create_app(Config(advertise_v3=True, node_mesh_enabled=False, route_lease_seconds=180.0))
    hub = app.state.hub
    route = "b" * 64
    requester_key, requester_public = _identity()
    target_key, target_public = _identity()

    def attach(socket):
        socket.send_json({"protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "ATTACH_ROUTE",
                          "id": "attach", "payload": {"routeTag": route}})
        response = socket.receive_json()
        assert response["type"] == "ATTACH_ROUTE" and response["inReplyTo"] == "attach"
        assert response["payload"] == {"routeTag": route, "ok": True, "leaseSeconds": 180.0}

    def ping(socket):
        socket.send_json({"protocol": PROTOCOL_VERSIONS["SESSION_V3"], "type": "PING", "id": "keepalive"})
        assert socket.receive_json() == {
            "protocol": PROTOCOL_VERSIONS["SESSION_V3"], "type": "PONG", "inReplyTo": "keepalive",
        }

    def discover(socket, *, exact_target=None):
        scope = {"routeTag": route}
        if exact_target is not None:
            scope["targetSessionId"] = exact_target
        socket.send_json({"protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "DISCOVER",
                          "id": "discover", "payload": scope})
        response = socket.receive_json()
        assert response["type"] == "PEERS" and response["inReplyTo"] == "discover"
        assert set(response["payload"]) == set(scope) | {"peers"}
        assert all(response["payload"][name] == value for name, value in scope.items())
        return response["payload"]["peers"]

    with TestClient(app) as client:
        with client.websocket_connect("/v3/ws") as requester_ws, client.websocket_connect("/v3/ws") as target_ws:
            requester = _prove_v3(client, app, requester_ws, requester_key, requester_public)
            target = _prove_v3(client, app, target_ws, target_key, target_public)
            attach(target_ws)
            expiry = hub.routes[route][target]
            assert expiry == 280.0
            clock[0] = 101.0
            attach(requester_ws)

            for now in (160.0, 220.0):
                clock[0] = now
                ping(requester_ws)
                ping(target_ws)
                assert hub.prune_stale_sessions() == []

            clock[0] = expiry - 0.001
            descriptor = hub.v3_peer_descriptor(target)
            assert discover(requester_ws) == discover(requester_ws, exact_target=target) == [descriptor]

            clock[0] = expiry
            ping(target_ws)
            assert hub.sessions[target]["proven"] and hub.sessions[target]["last_heartbeat"] == expiry
            assert hub.routes[route][target] == expiry
            assert hub.route_attachment_is_live(requester, route)
            assert discover(requester_ws) == discover(requester_ws, exact_target=target) == []
            assert hub.prune_routes() == 1
            assert hub.prune_stale_sessions() == []

            attach(target_ws)
            assert hub.routes[route][target] == expiry + 180.0
            assert discover(requester_ws) == discover(requester_ws, exact_target=target) == [descriptor]


def test_v3_federated_master_limits_exact_discovery_to_live_local_sessions(monkeypatch):
    app = create_app(Config(advertise_v3=True, node_mesh_enabled=True,
                            node_mesh_require_mtls=False, trusted_nodes_json="[]"))
    queries = []
    remote_session = "0" * 32
    _, remote_public = _identity()
    remote_key_id = hashlib.sha256(remote_public).hexdigest()
    remote_peer = {"sessionId": remote_session, "identityKeyHex": remote_public.hex(), "identityKeyId": remote_key_id,
                   "encryptionKeyHex": remote_public.hex(), "keyId": remote_key_id}

    async def discover(route):
        queries.append(route)
        return [remote_peer]

    monkeypatch.setattr(app.state.node_mesh.v3, "discover", discover)
    requester_key, requester_public = _identity()
    target_key, target_public = _identity()
    route = "b" * 64
    with TestClient(app) as client:
        manifest = client.get("/v3/manifest").json()
        assert app.state.trust.verify_signed_object(manifest)
        assert manifest["payload"]["capabilities"]["discoveryExactLocalSessionVersion"] == 1
        with client.websocket_connect("/v3/ws") as requester, client.websocket_connect("/v3/ws") as target:
            _prove_v3(client, app, requester, requester_key, requester_public)
            local_session = _prove_v3(client, app, target, target_key, target_public)
            frame = {"protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "id": "one", "payload": {"routeTag": route}}
            for socket in (requester, target):
                socket.send_json({**frame, "type": "ATTACH_ROUTE"})
                assert socket.receive_json()["payload"]["ok"] is True
            local_peer = app.state.hub.v3_peer_descriptor(local_session)
            for target_session, peers in ((local_session, [local_peer]), (remote_session, [])):
                requester.send_json({**frame, "type": "DISCOVER", "payload": {
                    "routeTag": route, "targetSessionId": target_session,
                }})
                response = requester.receive_json()
                assert response["type"] == "PEERS" and response["inReplyTo"] == "one"
                assert response["payload"] == {"routeTag": route, "targetSessionId": target_session, "peers": peers}
            assert queries == []
            requester.send_json({**frame, "type": "DISCOVER"})
            assert requester.receive_json()["payload"] == {"routeTag": route, "peers": [remote_peer, local_peer]}
            assert queries == [route]


def test_v3_admission_accepts_minimum_manifest_ttl_without_resigning_binding():
    app = create_app(Config(advertise_v3=True, manifest_ttl_seconds=60))
    _, public_raw = _identity()
    with TestClient(app) as client:
        first = client.get("/v3/manifest").json()
        grant = _admit_v3(client, app, public_raw)
        second = client.get("/v3/manifest").json()
        assert first == second
        assert app.state.trust.verify_admission_v3(grant, public_raw.hex(), "opaque-rendezvous")


def test_v3_origin_proof_deadline_and_strict_frame_paths_fail_closed():
    origin_app = create_app(Config(
        advertise_v3=True,
        allowed_origins_json='["https://allowed.example"]',
    ))
    with TestClient(origin_app) as client:
        with pytest.raises(WebSocketDisconnect) as rejected:
            with client.websocket_connect("/v3/ws", headers={"origin": "https://denied.example"}):
                pass
        assert rejected.value.code == 1008

    timeout_app = create_app(Config(advertise_v3=True, proof_deadline_seconds=0.02))
    with TestClient(timeout_app) as client:
        with client.websocket_connect("/v3/ws") as websocket:
            error = websocket.receive_json()
            assert error["type"] == "ERROR" and error["code"] == "proof-timeout"

    frame_app = create_app(Config(advertise_v3=True, max_frame_bytes=1024))
    with TestClient(frame_app) as client:
        with client.websocket_connect("/v3/ws") as websocket:
            websocket.send_text("x" * 1025)
            assert websocket.receive_json()["code"] == "frame-too-large"
            websocket.send_text("{")
            assert websocket.receive_json()["code"] == "bad-json"


def test_v3_admission_and_atlas_have_independent_retry_after_limits():
    app = create_app(Config(
        advertise_v3=True,
        v3_atlas_enabled=True,
        admission_rate_burst=1,
        admission_rate_per_second=0.000001,
        v3_atlas_rate_burst=1,
        v3_atlas_rate_per_second=0.000001,
    ))
    _, public_raw = _identity()
    with TestClient(app) as client:
        manifest = client.get("/v3/manifest").json()
        admission_request = {
            "publicKeyHex": public_raw.hex(),
            "nonce": "0123456789abcdef",
            "protocol": PROTOCOL_VERSIONS["SESSION_V3"],
            "capabilities": ["atlas-query"],
            "manifestHash": app.state.trust.manifest_hash(manifest),
        }
        first = client.post("/v3/admission", json=admission_request)
        assert first.status_code == 200
        limited = client.post("/v3/admission", json=admission_request)
        assert limited.status_code == 429 and limited.headers["retry-after"] == "1"
        query_request = {
            "grant": first.json()["grant"],
            "publicKeyHex": public_raw.hex(),
            "scopeTag": "c" * 64,
        }
        assert client.post("/v3/atlas/query", json=query_request).status_code == 200
        atlas_limited = client.post("/v3/atlas/query", json=query_request)
        assert atlas_limited.status_code == 429 and atlas_limited.headers["retry-after"] == "1"


def test_v3_status_reports_capacity_readiness_without_exposing_state():
    app = create_app(Config(advertise_v3=True, max_concurrency=1))
    with TestClient(app) as client:
        with client.websocket_connect("/v3/ws"):
            status = client.get("/v3/status").json()
            assert status["ready"] is False
            assert "session-capacity" in status["readinessReasons"]
            assert status["stateless"] is True


def test_v3_atlas_is_signed_bounded_opaque_and_ephemeral():
    app = create_app(Config(
        advertise_v3=True,
        v3_atlas_enabled=True,
        v3_max_atlas_records=2,
        v3_max_atlas_records_per_scope=2,
    ))
    private_key, public_raw = _identity()
    scope_tag = "a" * 64
    with TestClient(app) as client:
        grant = _admit_v3(client, app, public_raw, ["atlas-publish", "atlas-query"])
        record = _atlas_record(private_key, public_raw, scope_tag, int(time.time()))
        request = {"grant": grant, "publicKeyHex": public_raw.hex(), "advertisement": record}
        first = client.post("/v3/atlas", json=request)
        assert first.status_code == 200 and first.json()["duplicate"] is False
        duplicate = client.post("/v3/atlas", json=request)
        assert duplicate.status_code == 200 and duplicate.json()["duplicate"] is True
        query = client.post("/v3/atlas/query", json={
            "grant": grant, "publicKeyHex": public_raw.hex(), "scopeTag": scope_tag,
        })
        assert query.status_code == 200 and query.json()["records"] == [record]
        tampered = {**record, "ciphertextHex": "00" * 64}
        rejected = client.post("/v3/atlas", json={**request, "advertisement": tampered})
        assert rejected.status_code == 400
        assert app.state.v3_atlas.count() == 1


def test_v3_atlas_global_capacity_rejections_do_not_accumulate_empty_scopes():
    config = Config(v3_atlas_enabled=True, v3_max_atlas_records=1)
    store = V3AtlasStore(config, Metrics())
    private_key, public_raw = _identity()
    now = int(time.time())
    first = _atlas_record(private_key, public_raw, "a" * 64, now)
    assert store.publish(first, expected_key_hex=public_raw.hex(), now=now) is True
    for index in range(256):
        scope_tag = f"{index:064x}"
        record = _atlas_record(private_key, public_raw, scope_tag, now)
        with pytest.raises(AtlasValidationError, match="global capacity"):
            store.publish(record, expected_key_hex=public_raw.hex(), now=now)
    assert store.count() == 1
    assert len(store._records) == 1
    assert len(store._scopes) == 1


def test_v3_atlas_issuer_scope_quota_reserves_capacity_and_releases_expired_records():
    config = Config(
        v3_atlas_enabled=True,
        v3_max_atlas_records=8,
        v3_max_atlas_records_per_scope=3,
        v3_max_atlas_records_per_issuer_per_scope=2,
    )
    store = V3AtlasStore(config, Metrics())
    private_key, public_raw = _identity()
    peer_private_key, peer_public_raw = _identity()
    scope_tag = "d" * 64
    now = int(time.time())

    issuer_records = [
        _atlas_record(private_key, public_raw, scope_tag, now + offset)
        for offset in range(3)
    ]
    assert store.publish(issuer_records[0], expected_key_hex=public_raw.hex(), now=now) is True
    assert store.publish(issuer_records[1], expected_key_hex=public_raw.hex(), now=now + 1) is True
    with pytest.raises(AtlasValidationError, match="issuer scope capacity"):
        store.publish(issuer_records[2], expected_key_hex=public_raw.hex(), now=now + 2)

    peer_record = _atlas_record(peer_private_key, peer_public_raw, scope_tag, now + 2)
    assert store.publish(peer_record, expected_key_hex=peer_public_raw.hex(), now=now + 2) is True
    assert set(item["advertisementId"] for item in store.query(scope_tag, now=now + 2)) == {
        issuer_records[0]["advertisementId"],
        issuer_records[1]["advertisementId"],
        peer_record["advertisementId"],
    }

    replacement = _atlas_record(private_key, public_raw, scope_tag, now + 60)
    assert store.publish(replacement, expected_key_hex=public_raw.hex(), now=now + 60) is True
    remaining = store.query(scope_tag, now=now + 60)
    assert issuer_records[0] not in remaining
    assert issuer_records[1] in remaining
    assert peer_record in remaining
    assert replacement in remaining


def test_v3_atlas_accepts_the_advertised_default_maximum_payload_over_http():
    config = Config(advertise_v3=True, v3_atlas_enabled=True)
    app = create_app(config)
    private_key, public_raw = _identity()
    record = _atlas_record(
        private_key,
        public_raw,
        "b" * 64,
        int(time.time()),
        ciphertext_bytes=config.v3_max_atlas_payload_bytes,
    )
    with TestClient(app) as client:
        grant = _admit_v3(client, app, public_raw, ["atlas-publish"])
        response = client.post("/v3/atlas", json={
            "grant": grant,
            "publicKeyHex": public_raw.hex(),
            "advertisement": record,
        })
        assert response.status_code == 200, response.text


def test_v3_atlas_records_propagate_over_bounded_trusted_node_messages():
    async def run():
        common = dict(
            advertise_v3=True,
            v3_atlas_enabled=True,
            v3_atlas_mesh_enabled=True,
            v3_max_atlas_records_per_scope=2,
            v3_max_atlas_records_per_issuer_per_scope=1,
            node_mesh_enabled=True,
            node_mesh_require_mtls=False,
        )
        local_config = Config(
            **common,
            node_id="node-a",
            trusted_nodes_json=json.dumps([{
                "nodeId": "node-b", "url": "wss://b.example/v2/node", "serverKeyPin": "b" * 64,
            }]),
        )
        remote_config = Config(
            **common,
            node_id="node-b",
            trusted_nodes_json=json.dumps([{
                "nodeId": "node-a", "url": "wss://a.example/v2/node", "serverKeyPin": "a" * 64,
            }]),
        )
        local_metrics = Metrics()
        remote_metrics = Metrics()
        local_atlas = V3AtlasStore(local_config, local_metrics)
        remote_atlas = V3AtlasStore(remote_config, remote_metrics)
        local = NodeMesh(
            local_config, Hub(local_config, local_metrics), NodeTrust(local_config), local_metrics, local_atlas,
        )
        remote = NodeMesh(
            remote_config, Hub(remote_config, remote_metrics), NodeTrust(remote_config), remote_metrics, remote_atlas,
        )
        socket = _MeshSocket()
        local.connections = {"node-b": socket}
        private_key, public_raw = _identity()
        scope_tag = "c" * 64
        now = int(time.time())
        record = _atlas_record(private_key, public_raw, scope_tag, now)
        assert local_atlas.publish(record, expected_key_hex=public_raw.hex()) is True
        assert await local.publish_atlas(record) is True
        assert len(socket.messages) == 1 and socket.messages[0]["type"] == "ATLAS_PUBLISH"
        await remote._handle_message("node-a", _MeshSocket(), socket.messages[0])
        assert remote_atlas.query(scope_tag) == [record]
        await remote._handle_message("node-a", _MeshSocket(), socket.messages[0])
        assert remote_atlas.count() == 1
        issuer_limited = _atlas_record(private_key, public_raw, scope_tag, now + 1)
        await remote._handle_message(
            "node-a", _MeshSocket(), remote._message("ATLAS_PUBLISH", {
                "originNodeId": "node-a",
                "membershipEpoch": remote.config.node_mesh_membership_epoch,
                "record": issuer_limited,
            }),
        )
        assert remote_atlas.count() == 1
        peer_private_key, peer_public_raw = _identity()
        peer_record = _atlas_record(peer_private_key, peer_public_raw, scope_tag, now + 1)
        await remote._handle_message(
            "node-a", _MeshSocket(), remote._message("ATLAS_PUBLISH", {
                "originNodeId": "node-a",
                "membershipEpoch": remote.config.node_mesh_membership_epoch,
                "record": peer_record,
            }),
        )
        assert {item["advertisementId"] for item in remote_atlas.query(scope_tag)} == {
            record["advertisementId"], peer_record["advertisementId"],
        }
        tampered = {**record, "ciphertextHex": "00" * 64}
        await remote._handle_message(
            "node-a", _MeshSocket(), remote._message("ATLAS_PUBLISH", {
                "originNodeId": "node-a",
                "membershipEpoch": remote.config.node_mesh_membership_epoch,
                "record": tampered,
            }),
        )
        assert remote_atlas.count() == 2
        stale_epoch = remote._message("ATLAS_PUBLISH", {
            "originNodeId": "node-a",
            "membershipEpoch": remote.config.node_mesh_membership_epoch + 1,
            "record": record,
        })
        await remote._handle_message("node-a", _MeshSocket(), stale_epoch)
        assert remote_atlas.count() == 2
        return local_metrics.snapshot(), remote_metrics.snapshot()

    local_snapshot, remote_snapshot = asyncio.run(run())
    assert local_snapshot["counters"]["node_mesh_atlas_replications"] == 1
    assert remote_snapshot["counters"]["node_mesh_atlas_received"] == 2
    assert remote_snapshot["counters"]["node_mesh_atlas_duplicates"] == 1
    assert remote_snapshot["counters"]["node_mesh_atlas_validation_rejections"] == 2
    assert remote_snapshot["counters"]["node_mesh_atlas_epoch_rejections"] == 1


def test_v3_opaque_rendezvous_is_bound_replay_safe_and_route_scoped():
    app = create_app(Config(advertise_v3=True))
    private_a, public_a = _identity()
    private_b, public_b = _identity()
    route_tag = "b" * 64
    with TestClient(app) as client:
        with client.websocket_connect("/v3/ws") as ws_a, client.websocket_connect("/v3/ws") as ws_b:
            session_a = _prove_v3(client, app, ws_a, private_a, public_a)
            session_b = _prove_v3(client, app, ws_b, private_b, public_b)
            for websocket in (ws_a, ws_b):
                websocket.send_json({
                    "protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "ATTACH_ROUTE", "id": "attach",
                    "payload": {"routeTag": route_tag},
                })
                assert websocket.receive_json()["payload"]["ok"] is True
            ws_a.send_json({
                "protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "DISCOVER", "id": "discover",
                "payload": {"routeTag": route_tag},
            })
            peers = ws_a.receive_json()["payload"]["peers"]
            assert peers == [{
                "sessionId": session_b,
                "identityKeyHex": public_b.hex(),
                "identityKeyId": hashlib.sha256(public_b).hexdigest(),
                "encryptionKeyHex": public_b.hex(),
                "keyId": hashlib.sha256(public_b).hexdigest(),
            }]
            rendezvous = {
                "protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "RENDEZVOUS", "id": "r-1",
                "payload": _rendezvous_payload(
                    private_a, public_a, session_a, session_b, public_b, route_tag, "message-1",
                ),
            }
            ws_a.send_json(rendezvous)
            delivered = ws_b.receive_json()
            assert delivered["type"] == "RENDEZVOUS"
            assert delivered["payload"]["ciphertextHex"] == "7f" * 48
            ack = ws_a.receive_json()
            assert ack["type"] == "RENDEZVOUS_ACK" and ack["payload"]["delivered"] is True
            ws_a.send_json(rendezvous)
            replay = ws_a.receive_json()
            assert replay["type"] == "ERROR" and replay["code"] == "replay"
