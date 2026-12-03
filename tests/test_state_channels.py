# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Authenticated, route-bound State Channel SSE service invariants."""

import hashlib
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils as ec_utils
from fastapi.testclient import TestClient

from app.canonical import canonical_json_bytes
from app.config import Config
from app.main import create_app
from app.protocol import PROTOCOL_VERSIONS
from app.state_channels import (
    STATE_CHANNEL_MESSAGE_VERSIONS,
    STATE_CHANNEL_V2_FORMAT,
    _valid_message,
)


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


def _admit(client, app, public_raw, capabilities):
    manifest = client.get("/v3/manifest").json()
    response = client.post("/v3/admission", json={
        "publicKeyHex": public_raw.hex(),
        "nonce": f"admit-{time.time_ns()}",
        "protocol": PROTOCOL_VERSIONS["SESSION_V3"],
        "capabilities": capabilities,
        "manifestHash": app.state.trust.manifest_hash(manifest),
    })
    assert response.status_code == 200, response.text
    return response.json()["grant"]


def _prove_and_attach(client, app, websocket, private_key, public_raw, route_tag):
    grant = _admit(client, app, public_raw, ["opaque-rendezvous"])
    websocket.send_json({
        "protocol": PROTOCOL_VERSIONS["SESSION_V3"], "type": "HELLO", "id": "hello",
        "payload": {
            "grant": grant,
            "identityKeyHex": public_raw.hex(),
            "encryptionKeyHex": public_raw.hex(),
        },
    })
    challenge = websocket.receive_json()
    websocket.send_json({
        "protocol": PROTOCOL_VERSIONS["SESSION_V3"], "type": "PROVE", "id": "prove",
        "payload": {"signatureHex": _sign(private_key, bytes.fromhex(challenge["payload"]["challengeHex"]))},
    })
    assert websocket.receive_json()["type"] == "SESSION_READY"
    websocket.send_json({
        "protocol": PROTOCOL_VERSIONS["RENDEZVOUS_V3"], "type": "ATTACH_ROUTE", "id": "attach",
        "payload": {"routeTag": route_tag},
    })
    assert websocket.receive_json()["payload"]["ok"] is True


def _lease(client, app, private_key, public_raw, grant, route_tag, channel_id, role, nonce):
    signed_request = {
        "format": "particle-state-channel-lease-request/1",
        "publicKeyHex": public_raw.hex(),
        "routeTag": route_tag,
        "channelId": channel_id,
        "role": role,
        "nonce": nonce,
        "issuedAt": int(time.time()),
    }
    return client.post("/v3/state-channels/lease", json={
        "grant": grant,
        "request": signed_request,
        "signatureHex": _sign(private_key, canonical_json_bytes(signed_request)),
    })


def test_state_channel_manifest_and_capability_are_enabled_by_default():
    app = create_app(Config())
    with TestClient(app) as client:
        v2 = client.get("/v2/manifest").json()["payload"]
        v3 = client.get("/v3/manifest").json()["payload"]
        assert v2["protocols"][-1] == PROTOCOL_VERSIONS["STATE_CHANNEL"]
        assert v3["protocols"][-1] == PROTOCOL_VERSIONS["STATE_CHANNEL"]
        assert v3["capabilities"]["stateChannelsSse"] is True
        assert v3["capabilities"]["stateChannelMessageVersions"] == [2, 1]
        assert v3["endpoints"]["stateChannelSseV1"].endswith("/_api/state-channels/v1")
        assert v3["endpoints"]["stateChannelLeaseV3"].endswith("/v3/state-channels/lease")


def test_state_channel_lease_requires_proven_live_route_and_rejects_replay():
    app = create_app(Config())
    private_key, public_raw = _identity()
    route_tag = "a" * 64
    with TestClient(app) as client:
        grant = _admit(client, app, public_raw, ["state-channel-sse"])
        denied = _lease(
            client, app, private_key, public_raw, grant, route_tag, "realm/ui", "client",
            "state-lease-without-route",
        )
        assert denied.status_code == 403
        with client.websocket_connect("/v3/ws") as websocket:
            _prove_and_attach(client, app, websocket, private_key, public_raw, route_tag)
            grant = _admit(client, app, public_raw, ["state-channel-sse"])
            issued = _lease(
                client, app, private_key, public_raw, grant, route_tag, "realm/ui", "client",
                "state-lease-route-bound",
            )
            assert issued.status_code == 200, issued.text
            payload = issued.json()
            assert payload["channelId"] == "realm/ui" and payload["role"] == "client"
            assert payload["clientId"] == "client:" + hashlib.sha256(public_raw).hexdigest()
            assert payload["messageVersions"] == [2, 1]
            assert payload["resumeVersion"] == 1
            replay = _lease(
                client, app, private_key, public_raw, grant, route_tag, "realm/ui", "client",
                "state-lease-route-bound",
            )
            assert replay.status_code == 409


def test_state_channel_lease_identity_rejects_cross_client_streams_and_intents():
    app = create_app(Config())
    private_key, public_raw = _identity()
    route_tag = "c" * 64
    channel_id = "realm/ui"
    with TestClient(app) as client, client.websocket_connect("/v3/ws") as websocket:
        _prove_and_attach(client, app, websocket, private_key, public_raw, route_tag)
        grant = _admit(client, app, public_raw, ["state-channel-sse"])
        lease = _lease(
            client, app, private_key, public_raw, grant, route_tag, channel_id, "client",
            "state-client-identity-lease",
        ).json()
        victim_id = "victim-client"
        stream = client.get(
            f"/_api/state-channels/v1/{channel_id}/events",
            params={"token": lease["token"], "clientId": victim_id},
        )
        assert stream.status_code == 403
        intent = {
            "version": 1, "kind": "intent", "channelId": channel_id,
            "id": "impersonated-intent", "clientId": victim_id, "action": "set",
            "payload": {"ready": False}, "expectedRevision": None, "authorityEpoch": None,
            "createdAt": int(time.time() * 1000),
        }
        impersonated = client.post(
            f"/_api/state-channels/v1/{channel_id}/intents",
            headers={"Authorization": f"Bearer {lease['token']}", "X-Particle-State-Client": victim_id},
            json=intent,
        )
        assert impersonated.status_code == 403
        mismatched_body = client.post(
            f"/_api/state-channels/v1/{channel_id}/intents",
            headers={"Authorization": f"Bearer {lease['token']}", "X-Particle-State-Client": lease["clientId"]},
            json=intent,
        )
        assert mismatched_body.status_code == 403
        intent["clientId"] = lease["clientId"]
        legitimate = client.post(
            f"/_api/state-channels/v1/{channel_id}/intents",
            headers={"Authorization": f"Bearer {lease['token']}", "X-Particle-State-Client": lease["clientId"]},
            json=intent,
        )
        assert legitimate.status_code == 409  # Identity passed; no authority stream is connected.


def test_state_channel_roles_publish_snapshot_and_fail_closed_without_authority():
    app = create_app(Config())
    private_key, public_raw = _identity()
    route_tag = "b" * 64
    channel_id = "realm/ui"
    with TestClient(app) as client, client.websocket_connect("/v3/ws") as websocket:
        _prove_and_attach(client, app, websocket, private_key, public_raw, route_tag)
        grant = _admit(client, app, public_raw, ["state-channel-sse"])
        authority = _lease(
            client, app, private_key, public_raw, grant, route_tag, channel_id, "authority",
            "state-authority-lease",
        ).json()
        client_lease = _lease(
            client, app, private_key, public_raw, grant, route_tag, channel_id, "client",
            "state-client-lease-value",
        ).json()
        assert authority["clientId"] != client_lease["clientId"]
        projection = {
            "version": 1, "kind": "projection", "channelId": channel_id,
            "id": "projection-1", "projectionKind": "snapshot", "data": {"ready": True},
            "revision": 1, "sequence": 1, "authorityId": "host", "authorityEpoch": 1,
            "causedBy": None, "createdAt": int(time.time() * 1000),
        }
        published = client.post(
            f"/_api/state-channels/v1/{channel_id}/messages",
            headers={"Authorization": f"Bearer {authority['token']}", "X-Particle-State-Client": authority["clientId"]},
            json=projection,
        )
        assert published.status_code == 202, published.text
        snapshot = client.get(
            f"/_api/state-channels/v1/{channel_id}/snapshot",
            headers={"Authorization": f"Bearer {client_lease['token']}"},
        )
        assert snapshot.status_code == 200 and snapshot.json()["message"]["data"] == {"ready": True}
        wrong_role = client.post(
            f"/_api/state-channels/v1/{channel_id}/messages",
            headers={"Authorization": f"Bearer {client_lease['token']}", "X-Particle-State-Client": client_lease["clientId"]},
            json=projection,
        )
        assert wrong_role.status_code == 401
        intent = {
            "version": 1, "kind": "intent", "channelId": channel_id,
            "id": "intent-1", "clientId": client_lease["clientId"], "action": "set", "payload": {"ready": False},
            "expectedRevision": None, "authorityEpoch": None,
            "createdAt": int(time.time() * 1000),
        }
        no_authority = client.post(
            f"/_api/state-channels/v1/{channel_id}/intents",
            headers={"Authorization": f"Bearer {client_lease['token']}", "X-Particle-State-Client": client_lease["clientId"]},
            json=intent,
        )
        assert no_authority.status_code == 409
        assert app.state.metrics.snapshot()["counters"]["state_sse_messages"] == 1
        assert public_raw.hex() not in authority["token"]


def test_state_channel_payload_versions_expand_without_relabelling_v1():
    base = {
        "kind": "intent",
        "channelId": "realm/ui",
        "id": "intent-versioned",
        "clientId": "client-a",
        "action": "set",
        "payload": {"ready": True},
        "expectedRevision": None,
        "authorityEpoch": None,
        "createdAt": int(time.time() * 1000),
    }

    assert STATE_CHANNEL_MESSAGE_VERSIONS == (2, 1)
    assert _valid_message({"version": 1, **base}, "realm/ui", {"intent"})
    assert _valid_message(
        {"format": STATE_CHANNEL_V2_FORMAT, "version": 2, **base},
        "realm/ui",
        {"intent"},
    )
    assert not _valid_message({"version": 2, **base}, "realm/ui", {"intent"})
    assert not _valid_message({"version": 3, **base}, "realm/ui", {"intent"})
    assert not _valid_message({"version": True, **base}, "realm/ui", {"intent"})
    assert not _valid_message(
        {"version": 1, **{key: value for key, value in base.items() if key != "authorityEpoch"}},
        "realm/ui",
        {"intent"},
    )


def test_independent_routes_with_identical_channel_ids_cannot_share_snapshots():
    app = create_app(Config())
    channel = "realm/private"
    identity_a, key_a = _identity()
    identity_b, key_b = _identity()
    with TestClient(app) as client, client.websocket_connect("/v3/ws") as socket_a, client.websocket_connect("/v3/ws") as socket_b:
        leases = []
        for index, (private, public, socket, route) in enumerate((
            (identity_a, key_a, socket_a, "a" * 64),
            (identity_b, key_b, socket_b, "b" * 64),
        )):
            _prove_and_attach(client, app, socket, private, public, route)
            grant = _admit(client, app, public, ["state-channel-sse"])
            response = _lease(client, app, private, public, grant, route, channel, "authority", f"isolated-channel-lease-{index}")
            assert response.status_code == 200
            leases.append(response.json())
        endpoint = f"/_api/state-channels/v1/{channel}"
        headers_a = {"Authorization": f"Bearer {leases[0]['token']}", "X-Particle-State-Client": leases[0]["clientId"]}
        headers_b = {"Authorization": f"Bearer {leases[1]['token']}", "X-Particle-State-Client": leases[1]["clientId"]}
        projection = {
            "version": 1, "kind": "projection", "channelId": channel, "id": "private-projection",
            "projectionKind": "snapshot", "data": {"private": "route-a"}, "revision": 1,
            "sequence": 1, "authorityId": "host", "authorityEpoch": 1, "causedBy": None,
            "createdAt": int(time.time() * 1000),
        }
        assert client.post(endpoint + "/messages", headers=headers_a, json=projection).status_code == 202
        assert client.get(endpoint + "/snapshot", headers=headers_b).status_code == 404
        projection["data"] = {"private": "route-b"}
        assert client.post(endpoint + "/messages", headers=headers_b, json=projection).status_code == 202
        assert client.get(endpoint + "/snapshot", headers=headers_a).json()["message"]["data"] == {"private": "route-a"}
        assert client.get(endpoint + "/snapshot", headers=headers_b).json()["message"]["data"] == {"private": "route-b"}
        projection.update(projectionKind="merge-patch", data={"constructor": "invalid"})
        assert client.post(endpoint + "/messages", headers=headers_a, json=projection).status_code == 400
        assert client.get(endpoint + "/snapshot", headers=headers_a).json()["message"]["data"] == {"private": "route-a"}
