# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

import asyncio
import hashlib
import json
import time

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
from app.protocol import PROTOCOL_VERSIONS
from app.trust import NodeTrust
from app.v3_atlas import ATLAS_FORMAT, AtlasValidationError, V3AtlasStore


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
    app = create_app(Config(advertise_v3=True))
    with TestClient(app) as client:
        manifest = client.get("/v3/manifest").json()
        assert app.state.trust.verify_signed_object(manifest)
        payload = manifest["payload"]
        assert payload["format"] == "particle-node-manifest/3"
        assert payload["capabilities"]["stateless"] is True
        assert payload["capabilities"]["persistentRealmState"] is False
        assert payload["capabilities"]["downgradePolicy"] == "fail-closed-after-v3-advertisement"
        _, public_raw = _identity()
        stale = client.post("/v3/admission", json={
            "publicKeyHex": public_raw.hex(), "nonce": "0123456789abcdef",
            "protocol": PROTOCOL_VERSIONS["SESSION_V3"], "capabilities": ["opaque-rendezvous"],
            "manifestHash": "0" * 64,
        })
        assert stale.status_code == 409
        grant = _admit_v3(client, app, public_raw)
        assert app.state.trust.verify_admission_v3(grant, public_raw.hex(), "opaque-rendezvous")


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
        record = _atlas_record(private_key, public_raw, scope_tag, int(time.time()))
        assert local_atlas.publish(record, expected_key_hex=public_raw.hex()) is True
        assert await local.publish_atlas(record) is True
        assert len(socket.messages) == 1 and socket.messages[0]["type"] == "ATLAS_PUBLISH"
        await remote._handle_message("node-a", _MeshSocket(), socket.messages[0])
        assert remote_atlas.query(scope_tag) == [record]
        await remote._handle_message("node-a", _MeshSocket(), socket.messages[0])
        assert remote_atlas.count() == 1
        tampered = {**record, "ciphertextHex": "00" * 64}
        await remote._handle_message(
            "node-a", _MeshSocket(), remote._message("ATLAS_PUBLISH", {
                "originNodeId": "node-a",
                "membershipEpoch": remote.config.node_mesh_membership_epoch,
                "record": tampered,
            }),
        )
        assert remote_atlas.count() == 1
        stale_epoch = remote._message("ATLAS_PUBLISH", {
            "originNodeId": "node-a",
            "membershipEpoch": remote.config.node_mesh_membership_epoch + 1,
            "record": record,
        })
        await remote._handle_message("node-a", _MeshSocket(), stale_epoch)
        assert remote_atlas.count() == 1
        return local_metrics.snapshot(), remote_metrics.snapshot()

    local_snapshot, remote_snapshot = asyncio.run(run())
    assert local_snapshot["counters"]["node_mesh_atlas_replications"] == 1
    assert remote_snapshot["counters"]["node_mesh_atlas_received"] == 1
    assert remote_snapshot["counters"]["node_mesh_atlas_duplicates"] == 1
    assert remote_snapshot["counters"]["node_mesh_atlas_validation_rejections"] == 1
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
