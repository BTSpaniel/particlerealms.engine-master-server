# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
The stream relay (Masterserver/streams): its wire format, its address check, its
configuration, its daily counts, who it accepts, and streams end to end.

End to end, the relay runs inside the real application (``create_app``) and is
spoken to over its real WebSocket route. Two things stand in, both passed to
the relay as it allows: the resolver, which gives the test's names public
addresses, and the function that opens a connection, which sends each of those
addresses to a small server on this machine. Every check still runs on the
addresses the resolver returned.
"""

import asyncio
import hashlib
import json
import socket
import socketserver
import threading
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.config import Config
from app.main import create_app
from settlement.contracts import content_id, signing_bytes
from settlement.identity import fingerprint, key_id, public_key_hex, sign_hex
from streams import frames
from streams.addresses import AddressRefused, NameNotFound, is_public_ipv4, resolve_public
from streams.frames import (BROKEN, CREDIT, DATA, DENIED, END, FAILED, IDLE, LIMIT, NOT_FOUND, OPEN, OPENED, PROTOCOL,
                            PROTOCOL_ERROR, REFUSED, RESET, UNREACHABLE, WINDOW, FrameError)
from streams.passport import PassportRefused, proof_message, verify_session_passport
from streams.policy import PolicyError, parse_policy
from streams.usage import ADDRESS, PASSPORT, TOTAL, Usage

NOW = lambda: time.time_ns() // 1_000_000   # noqa: E731


# ----- a Passport and its device, made as the browser makes them -----------------------------------------

class Passport:
    """A Passport with one key, and the records it signs."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.public = public_key_hex(self.key)
        self.id = key_id(self.public)
        when = NOW() - 60_000
        self.events = [self._event({"sequence": 0, "type": "genesis", "previousEventId": None, "previousKey": None,
                                    "nextKey": {"publicKeyHex": self.public, "fingerprint": fingerprint(self.public), "activatedAt": when},
                                    "occurredAt": when, "reason": "created", "recovery": None}, ["self"])]

    def _event(self, fields, roles):
        body = {"format": "realm-passport-event-v1", "passportId": self.id, **fields}
        signature = sign_hex(self.key, signing_bytes(body, "realm-network.passport-lineage.signature", body["format"]))
        return {**body, "eventId": content_id(body, "realm-network.passport-lineage", body["format"]),
                "signatures": [{"role": role, "publicKeyHex": self.public, "fingerprint": fingerprint(self.public), "signatureHex": signature}
                               for role in roles]}

    def revoke(self):
        last = self.events[-1]
        self.events.append(self._event({"sequence": len(self.events), "type": "revocation", "previousEventId": last["eventId"],
                                        "previousKey": self.events[0]["nextKey"], "nextKey": None, "occurredAt": NOW() - 1000,
                                        "reason": "lost", "recovery": None}, ["current"]))

    @property
    def lineage(self):
        return {"format": "realm-passport-lineage-v1", "passportId": self.id, "rootFingerprint": fingerprint(self.public), "events": self.events}

    def grant(self, device_public, scopes=("realm.connect",), expires_in=3_600_000, signer=None):
        body = {"format": "realm-device-grant-v1", "passportId": self.id, "deviceId": key_id(device_public, "device"),
                "devicePublicKeyHex": device_public, "deviceFingerprint": fingerprint(device_public), "label": "test device",
                "scopes": sorted(scopes), "issuedAt": NOW() - 1000, "expiresAt": None if expires_in is None else NOW() + expires_in,
                "issuer": {"publicKeyHex": self.public, "fingerprint": fingerprint(self.public)}}
        return {**body, "grantId": content_id(body, "realm-network.passport", body["format"]),
                "signatureHex": sign_hex(signer or self.key, signing_bytes(body, "realm-network.passport.signature", body["format"]))}


class Device:
    def __init__(self, passport=None, **grant):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.public = public_key_hex(self.key)
        self.passport = passport or Passport()
        self.grant = self.passport.grant(self.public, **grant)


# ----- small servers that stand in for the internet -----------------------------------------------------

class _Echo(socketserver.BaseRequestHandler):
    """Sends back what it receives; when the client has finished sending, says how much it got and closes."""

    def handle(self):
        total = 0
        while True:
            data = self.request.recv(65536)
            if not data:
                break
            total += len(data)
            self.request.sendall(data)
        self.request.sendall(f"|total={total}".encode())


class _Flood(socketserver.BaseRequestHandler):
    """Sends a fixed number of bytes, whose count the first line it reads names, and closes."""

    def handle(self):
        count = int(self.request.recv(64).split(b"\n")[0])
        block = bytes(range(256)) * 64
        while count > 0:
            piece = block[:min(len(block), count)]
            self.request.sendall(piece)
            count -= len(piece)


class _Silent(socketserver.BaseRequestHandler):
    """Accepts and says nothing until the other end goes."""

    def handle(self):
        while self.request.recv(4096):
            pass


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@pytest.fixture
def internet():
    """Names with public addresses, and the local servers behind them."""
    servers = {name: _Server(("127.0.0.1", 0), handler) for name, handler in
               (("echo.test", _Echo), ("flood.test", _Flood), ("silent.test", _Silent))}
    for server in servers.values():
        threading.Thread(target=server.serve_forever, daemon=True).start()
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))                 # bound, never listening: connecting to it is refused
    names = {"echo.test": ["93.184.216.34"], "flood.test": ["93.184.216.35"], "silent.test": ["93.184.216.36"],
             "closed.test": ["93.184.216.37"], "lost.test": ["93.184.216.38"],
             "inward.test": ["192.168.1.1"], "mixed.test": ["93.184.216.34", "10.0.0.5"], "loop.test": ["127.0.0.1"],
             "shared.test": ["100.64.0.9"], "metadata.test": ["169.254.169.254"]}
    local = {"93.184.216.34": servers["echo.test"].server_address[1], "93.184.216.35": servers["flood.test"].server_address[1],
             "93.184.216.36": servers["silent.test"].server_address[1], "93.184.216.37": closed.getsockname()[1]}
    world = type("World", (), {})()
    world.resolved, world.connected = [], []

    async def resolve(host, port):
        world.resolved.append(host)
        if host not in names:
            raise NameNotFound(host)
        return names[host]

    async def connect(address, port):
        world.connected.append((address, port))
        if address not in local:
            raise OSError("no route")
        return await asyncio.open_connection("127.0.0.1", local[address], limit=WINDOW)

    world.resolve, world.connect = resolve, connect
    world.hosts = sorted(names) + ["192.168.1.1", "nowhere.test"]
    yield world
    for server in servers.values():
        server.shutdown()
        server.server_close()
    closed.close()


def relay_app(tmp_path, internet, limits=None, hosts=None, scope="realm.connect", **config):
    """The real application with the relay on, its resolver and connector replaced by the test's."""
    file = tmp_path / "streams.json"
    file.write_text(json.dumps({
        "enabled": True, "databasePath": "streams.sqlite", "requiredScope": scope,
        "allow": [{"host": host, "ports": [80]} for host in (hosts or internet.hosts)],
        "limits": limits or {},
    }), encoding="utf-8")
    app = create_app(Config(stream_relay_config_file=str(file), **config))
    app.state.stream_relay.resolve = internet.resolve
    app.state.stream_relay.connect = internet.connect
    return app


class Client:
    """One side of a relay session, speaking the protocol by hand."""

    def __init__(self, app, websocket, device):
        self.app, self.ws, self.device = app, websocket, device
        self.ready = None

    def hello(self, **changes):
        trust = self.app.state.trust
        payload = {"grant": trust.issue_admission_v3(self.device.public, "0123456789abcdef", ["opaque-rendezvous"]),
                   "identityKeyHex": self.device.public, "passportLineage": self.device.passport.lineage, "deviceGrant": self.device.grant}
        payload.update(changes)
        self.ws.send_json({"protocol": PROTOCOL, "type": "HELLO", "payload": payload})
        return self.ws.receive_json()

    def handshake(self, **changes):
        challenge = self.hello(**changes)
        assert challenge["type"] == "CHALLENGE", challenge
        message = proof_message(challenge["payload"]["nodeId"], bytes.fromhex(challenge["payload"]["challengeHex"]))
        self.ws.send_json({"protocol": PROTOCOL, "type": "PROVE", "payload": {"signatureHex": sign_hex(self.device.key, message)}})
        self.ready = self.ws.receive_json()
        assert self.ready["type"] == "READY", self.ready
        return self

    def send(self, frame):
        self.ws.send_bytes(frame)

    def frame(self):
        return frames.decode(self.ws.receive_bytes())

    def open(self, stream, host, port=80, credit=WINDOW):
        """Open a stream and give the relay credit. Returns the relay's answer."""
        self.send(frames.encode_open(stream, host, port))
        kind, number, payload = self.frame()
        assert number == stream
        if kind == OPENED and credit:
            self.send(frames.encode_number(CREDIT, stream, credit))
        return kind, payload

    def read(self, stream, count=None, regrant=True):
        """Read DATA for a stream until it ends, or until `count` bytes have come. Returns the bytes and how it stopped."""
        got = bytearray()
        while count is None or len(got) < count:
            kind, number, payload = self.frame()
            assert number == stream, (kind, number)
            if kind == DATA:
                got += payload
                if regrant:
                    self.send(frames.encode_number(CREDIT, stream, len(payload)))
            elif kind == CREDIT:
                continue
            else:
                return bytes(got), (kind, payload)
        return bytes(got), None


def session(app, device=None, **headers):
    """A context manager: the application, a socket on the relay's route and a client for it."""
    class _Session:
        def __enter__(self):
            self.http = TestClient(app)
            self.http.__enter__()
            self.socket = self.http.websocket_connect("/v3/streams", headers=dict(headers))
            self.ws = self.socket.__enter__()
            return Client(app, self.ws, device or Device())

        def __exit__(self, *error):
            try:
                self.socket.__exit__(None, None, None)
            except Exception:
                pass
            self.http.__exit__(None, None, None)
    return _Session()


def refused(client, **changes):
    """The ERROR code a handshake ends with."""
    reply = client.hello(**changes)
    if reply["type"] == "CHALLENGE":
        client.ws.send_json({"protocol": PROTOCOL, "type": "PROVE", "payload": {"signatureHex": changes.get("_signature", "00" * 64)}})
        reply = client.ws.receive_json()
    assert reply["type"] == "ERROR", reply
    return reply["payload"]["code"]


# ----- the pieces, on their own ---------------------------------------------------------------------------

def test_frames_round_trip_and_malformed_ones_are_refused():
    assert frames.decode(frames.encode_open(7, "Files.Example.org.", 443))[:2] == (OPEN, 7)
    assert frames.decode_open(frames.decode(frames.encode_open(7, "Files.Example.org.", 443))[2]) == ("files.example.org", 443)
    assert frames.decode(frames.encode(DATA, 3, b"abc")) == (DATA, 3, b"abc")
    assert frames.number(frames.decode(frames.encode_number(CREDIT, 9, 65536))[2]) == 65536
    assert frames.decode(frames.encode_reason(RESET, 2, IDLE)) == (RESET, 2, bytes((IDLE,)))
    for bad in (b"", b"\x04\x00\x00", frames.encode(99, 1), frames.encode(DATA, 0, b"x"), frames.encode(DATA, 1),
                frames.encode(DATA, 1, b"x" * (frames.MAX_DATA + 1)), frames.encode(CREDIT, 1, b"\x00"), frames.encode(END, 1, b"x"),
                frames.encode(RESET, 1), frames.encode(OPEN, 1, b"\x00"), frames.encode(OPEN, 1, b"\x00\x50" + b"a" * 300)):
        with pytest.raises(FrameError):
            frames.decode(bad)
    for host in (b"", b"exa mple.org", b"a/b", "bücher.example".encode("utf-8"), b"[::1]"):
        with pytest.raises(FrameError):
            frames.decode_open(b"\x00\x50" + host)
    with pytest.raises(FrameError):
        frames.decode_open(b"\x00\x00example.org")        # port 0


def test_only_public_ipv4_addresses_pass():
    for address in ("8.8.8.8", "93.184.216.34", "1.1.1.1"):
        assert is_public_ipv4(address), address
    for address in ("127.0.0.1", "127.9.9.9", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254",
                    "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.1", "240.0.0.1",
                    "::1", "2001:4860:4860::8888", "::ffff:8.8.8.8", "fe80::1", "example.org", "", "8.8.8"):
        assert not is_public_ipv4(address), address

    async def check():
        async def resolver(table):
            async def resolve(host, port):
                if host not in table:
                    raise NameNotFound(host)
                return table[host]
            return resolve
        resolve = await resolver({"good": ["8.8.8.8", "1.1.1.1"], "inward": ["192.168.1.1"], "mixed": ["8.8.8.8", "127.0.0.1"], "empty": []})
        assert await resolve_public("good", 80, resolve) == "8.8.8.8"
        for name in ("inward", "mixed"):
            with pytest.raises(AddressRefused):
                await resolve_public(name, 80, resolve)       # one private address among public ones is enough to refuse
        for name in ("empty", "missing"):
            with pytest.raises(NameNotFound):
                await resolve_public(name, 80, resolve)
    asyncio.run(check())


def test_the_configuration_is_checked_and_an_unknown_key_is_an_error(tmp_path):
    good = {"enabled": True, "databasePath": "x.sqlite", "allow": [{"host": "dl-cdn.alpinelinux.org", "ports": [80, 443]}]}
    policy = parse_policy(good, tmp_path)
    assert policy.allows("dl-cdn.alpinelinux.org", 443) and not policy.allows("dl-cdn.alpinelinux.org", 22)
    assert not policy.allows("alpinelinux.org", 80) and not policy.allows("x.dl-cdn.alpinelinux.org", 80)
    assert policy.database_path == tmp_path / "x.sqlite" and policy.limits["streamsPerSession"] == 16
    assert policy.listed() == [{"host": "dl-cdn.alpinelinux.org", "ports": [80, 443]}]
    for change in ({"enabled": False}, {"allow": []}, {"allow": [{"host": "*.example.org", "ports": [80]}]},
                   {"allow": [{"host": "Example.org", "ports": [80]}]}, {"allow": [{"host": "example.org", "ports": [0]}]},
                   {"allow": [{"host": "example.org", "ports": [80]}, {"host": "example.org", "ports": [443]}]},
                   {"allow": [{"host": "example.org"}]}, {"limits": {"bytesPerDayPerPasport": 5}},
                   {"limits": {"streamsPerSession": 0}}, {"limits": {"sessions": True}}, {"allowAll": True}, {"requiredScope": ""}):
        with pytest.raises(PolicyError):
            parse_policy({**good, **change}, tmp_path)


def test_daily_counts_retry_a_busy_database_without_losing_pending_bytes(tmp_path):
    import sqlite3

    path = tmp_path / "busy.sqlite"
    usage = Usage(path)
    writer = sqlite3.connect(path, isolation_level=None)
    try:
        usage.database.execute("PRAGMA busy_timeout=0")
        writer.execute("BEGIN IMMEDIATE")
        usage.add("prid:a", "203.0.113.5", 37)
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            usage.flush()
        writer.execute("ROLLBACK")
        usage.flush()
        assert writer.execute("SELECT bytes FROM stream_usage_v1 ORDER BY kind").fetchall() == [(37,)] * 3
    finally:
        writer.close()
        usage.close()


def test_the_daily_counts_survive_a_restart_and_start_again_each_day(tmp_path):
    clock = [1_800_000_000.0]
    path = tmp_path / "usage.sqlite"
    usage = Usage(path, clock=lambda: clock[0])
    usage.add("prid:a", "203.0.113.5", 1000)
    usage.add("prid:b", "203.0.113.5", 250)
    assert (usage.used(PASSPORT, "prid:a"), usage.used(ADDRESS, "203.0.113.5"), usage.used(TOTAL)) == (1000, 1250, 1250)
    usage.close()
    again = Usage(path, clock=lambda: clock[0])
    assert (again.used(PASSPORT, "prid:a"), again.used(PASSPORT, "prid:b"), again.used(ADDRESS, "203.0.113.5"), again.used(TOTAL)) == (1000, 250, 1250, 1250)
    again.add("prid:a", "203.0.113.5", 5)
    again.flush()
    clock[0] += 86_400                           # the next day
    assert (again.used(PASSPORT, "prid:a"), again.used(TOTAL)) == (0, 0)
    again.add("prid:a", "203.0.113.5", 7)
    clock[0] += 86_400                           # and the one after: the first day's rows are gone from the file
    assert again.used(PASSPORT, "prid:a") == 0
    again.close()
    import sqlite3
    rows = sqlite3.connect(str(path)).execute("SELECT COUNT(DISTINCT day), SUM(bytes) FROM stream_usage_v1").fetchone()
    assert rows == (1, 21)                       # only the second day's three counts of 7 are left


def test_owner_device_removal_is_durable_and_checked_after_challenge(tmp_path, internet):
    removed = Device()
    sibling = Device(removed.passport)
    owner = removed.passport
    body = {"format": "realm-device-revocation-v1", "issuer": removed.grant["issuer"],
            "passportId": owner.id, "deviceId": removed.grant["deviceId"], "grantId": removed.grant["grantId"],
            "revokedAt": NOW(), "reason": "device-removed"}
    record = {**body, "revocationId": content_id(body, "realm-network.passport", body["format"]),
              "signatureHex": sign_hex(owner.key, signing_bytes(body, "realm-network.passport.signature", body["format"]))}
    submission = {"passportLineage": owner.lineage, "deviceGrant": removed.grant, "revocation": record}
    endpoint = "/v3/streams"
    for first_boot in (True, False):
        app = relay_app(tmp_path, internet)
        with TestClient(app) as http, http.websocket_connect("/v3/streams") as ws:
            client = Client(app, ws, removed)
            challenge = client.hello()
            assert challenge["type"] == "CHALLENGE"
            if first_boot:
                assert http.post(endpoint, json={**submission, "deviceGrant": sibling.grant}).status_code == 400
                assert http.post(endpoint, json={**submission, "passportLineage": Passport().lineage}).status_code == 400
                import sqlite3
                usage = app.state.stream_relay.usage
                usage.database.execute("PRAGMA busy_timeout=0")
                writer = sqlite3.connect(usage.path, isolation_level=None)
                try:
                    writer.execute("BEGIN IMMEDIATE")
                    assert http.post(endpoint, json=submission).status_code == 503
                    assert not usage.device_removed(owner.id, removed.grant)
                finally:
                    writer.close()
                for _ in range(2):
                    assert http.post(endpoint, json=submission).json() == {"committed": True, "revocationId": record["revocationId"]}
            proof = proof_message(challenge["payload"]["nodeId"], bytes.fromhex(challenge["payload"]["challengeHex"]))
            ws.send_json({"protocol": PROTOCOL, "type": "PROVE", "payload": {"signatureHex": sign_hex(removed.key, proof)}})
            assert ws.receive_json()["payload"]["code"] == "device-revoked"
            with http.websocket_connect("/v3/streams") as other:
                Client(app, other, sibling).handshake()


def test_a_session_is_a_passport_shown_by_a_device_it_granted():
    device, now = Device(), NOW()
    lineage, grant = device.passport.lineage, device.grant
    assert verify_session_passport(lineage, grant, device.public, "realm.connect", now) == device.passport.id

    def code(*arguments):
        with pytest.raises(PassportRefused) as refusal:
            verify_session_passport(*arguments)
        return refusal.value.code

    other = Device()
    assert code(lineage, grant, other.public, "realm.connect", now) == "grant-device-invalid"            # another device's key
    assert code(other.passport.lineage, grant, device.public, "realm.connect", now) == "grant-current-issuer-required"   # another Passport's lineage
    assert code(lineage, grant, device.public, "guest.streams", now) == "grant-scope-missing"
    assert code(lineage, device.passport.grant(device.public, expires_in=-5000), device.public, "realm.connect", now) == "grant-expired"
    assert code(lineage, {**grant, "label": "changed"}, device.public, "realm.connect", now) == "passport-record-id"      # altered after signing
    assert code(lineage, device.passport.grant(device.public, signer=other.key), device.public, "realm.connect", now) == "signature-invalid"
    assert code({**lineage, "passportId": other.passport.id}, grant, device.public, "realm.connect", now) in ("lineage-link-invalid", "genesis-key-invalid")
    assert code(lineage, {key: value for key, value in grant.items() if key != "scopes"}, device.public, "realm.connect", now) == "record-fields-invalid"
    assert code("lineage", None, device.public, "realm.connect", now) in ("record-required", "passport-proof-invalid")
    device.passport.revoke()
    assert code(device.passport.lineage, grant, device.public, "realm.connect", now) == "passport-revoked"


# ----- the handshake --------------------------------------------------------------------------------------

def test_switched_on_the_relay_adds_one_public_route_and_nothing_else(tmp_path, internet):
    def paths(app):
        found = set()
        def walk(routes):
            for route in routes:
                if isinstance(getattr(route, "path", None), str):
                    found.add(route.path)
                if getattr(route, "original_router", None) is not None:
                    walk(route.original_router.routes)
        walk(app.router.routes)
        return found
    assert paths(relay_app(tmp_path, internet)) - paths(create_app(Config())) == {"/v3/streams"}
    assert paths(create_app(Config())) - paths(relay_app(tmp_path, internet)) == set()


def test_the_relay_is_off_unless_its_configuration_is_named():
    app = create_app(Config())
    assert app.state.stream_relay is None
    with TestClient(app) as http, pytest.raises(WebSocketDisconnect):
        with http.websocket_connect("/v3/streams"):
            pass


def test_a_good_handshake_is_told_what_it_may_ask_for(tmp_path, internet):
    app = relay_app(tmp_path, internet, hosts=["echo.test"])
    device = Device()
    with session(app, device) as client:
        ready = client.handshake().ready["payload"]
        assert ready["passportId"] == device.passport.id
        assert ready["allow"] == [{"host": "echo.test", "ports": [80]}]
        assert (ready["window"], ready["maxData"], ready["maxStreams"]) == (WINDOW, frames.MAX_DATA, 16)
        assert ready["bytesLeftToday"] == 512 * 1024 * 1024


def test_a_handshake_without_a_real_passport_is_refused(tmp_path, internet):
    app = relay_app(tmp_path, internet)
    device, other = Device(), Device()
    trust = app.state.trust
    cases = {
        "bad-grant": {"grant": trust.issue_admission_v3(other.public, "0123456789abcdef", ["opaque-rendezvous"])},   # admission for another key
        "bad-key": {"identityKeyHex": "04" + "00" * 64},
        "grant-device-invalid": {"deviceGrant": device.passport.grant(other.public)},                               # this Passport, another device
        "grant-current-issuer-required": {"deviceGrant": other.passport.grant(device.public)},                       # granted by another Passport
        "grant-scope-missing": {"deviceGrant": device.passport.grant(device.public, scopes=("realm.sync",))},
        "grant-expired": {"deviceGrant": device.passport.grant(device.public, expires_in=-1000)},
    }
    for expected, change in cases.items():
        with session(app, device) as client:
            assert refused(client, **change) == expected
    with session(app, device) as client:
        assert refused(client) == "prove-failed"                 # the right records, a wrong signature
    # A signature over the bare challenge, as the Masterserver's other sockets ask for, is of no use here.
    with session(app, device) as client:
        challenge = client.hello()
        bare = sign_hex(device.key, bytes.fromhex(challenge["payload"]["challengeHex"]))
        client.ws.send_json({"protocol": PROTOCOL, "type": "PROVE", "payload": {"signatureHex": bare}})
        assert client.ws.receive_json()["payload"]["code"] == "prove-failed"
    # A message that is not the next one of the handshake, and a binary frame before it is done.
    with session(app, device) as client:
        client.ws.send_json({"protocol": PROTOCOL, "type": "PROVE", "payload": {"signatureHex": "00" * 64}})
        assert client.ws.receive_json()["payload"]["code"] == "bad-message"
    with session(app, device) as client:
        client.ws.send_bytes(frames.encode_open(1, "echo.test", 80))
        assert client.ws.receive_json()["payload"]["code"] == "text-frame-required"
    assert app.state.stream_relay.session_count == 0
    assert not internet.resolved and not internet.connected


def test_a_page_from_another_origin_is_refused_before_anything_is_read(tmp_path, internet):
    app = relay_app(tmp_path, internet, allowed_origins_json='["https://particlerealms.online"]')
    with TestClient(app) as http:
        with pytest.raises(WebSocketDisconnect):
            with http.websocket_connect("/v3/streams", headers={"origin": "https://elsewhere.example"}):
                pass
        with http.websocket_connect("/v3/streams", headers={"origin": "https://particlerealms.online"}) as ws:
            Client(app, ws, Device()).handshake()


# ----- streams ----------------------------------------------------------------------------------------------

def test_bytes_go_both_ways_unchanged_and_each_direction_ends_on_its_own(tmp_path, internet):
    app = relay_app(tmp_path, internet)
    payload = hashlib.sha256(b"seed").digest() * 12_000          # 384,000 bytes: six windows
    with session(app) as client:
        client.handshake()
        kind, answer = client.open(1, "echo.test")
        assert kind == OPENED and frames.number(answer) == WINDOW
        credit, sent, got = WINDOW, 0, bytearray()
        while sent < len(payload):
            while credit and sent < len(payload):
                piece = payload[sent:sent + min(frames.MAX_DATA, credit)]
                client.send(frames.encode(DATA, 1, piece))
                sent, credit = sent + len(piece), credit - len(piece)
            while not credit:
                kind, _, body = client.frame()
                if kind == CREDIT:
                    credit += frames.number(body)
                else:
                    assert kind == DATA
                    got += body
                    client.send(frames.encode_number(CREDIT, 1, len(body)))
        # The client has finished sending. The far end still answers, and then finishes too.
        client.send(frames.encode(END, 1))
        rest, stopped = client.read(1)
        got += rest
        assert stopped == (END, b"")
        assert bytes(got) == payload + f"|total={len(payload)}".encode()
        relay = app.state.stream_relay
        assert internet.resolved == ["echo.test"] and internet.connected == [("93.184.216.34", 80)]
        assert relay.usage.used(TOTAL) == len(payload) * 2 + len(f"|total={len(payload)}")
        assert relay.usage.used(PASSPORT, client.device.passport.id) == relay.usage.used(TOTAL)
        for _ in range(100):
            if not _open_streams(app):
                break
            time.sleep(0.02)
        assert _open_streams(app) == 0, "a finished stream was kept"


def _open_streams(app):
    """How many streams the relay's sessions still hold."""
    return sum(len(item.streams) for item in list(app.state.stream_relay.live))


def test_only_listed_hosts_and_ports_are_opened_and_nothing_inward(tmp_path, internet):
    app = relay_app(tmp_path, internet)
    with session(app) as client:
        client.handshake()
        # Not on the list, a port not on the list, and text that is not a host: denied without a lookup.
        assert client.open(1, "example.org") == (FAILED, bytes((DENIED,)))
        assert client.open(2, "echo.test", 22) == (FAILED, bytes((DENIED,)))
        client.send(frames.encode(OPEN, 3, b"\x00\x50exa mple"))
        assert client.frame() == (FAILED, 3, bytes((DENIED,)))
        assert internet.resolved == []
        # On the list, but the name leads inward: denied after the lookup, and never connected to.
        for number, host in enumerate(("inward.test", "mixed.test", "loop.test", "shared.test", "metadata.test", "192.168.1.1"), start=4):
            assert client.open(number, host) == (FAILED, bytes((DENIED,))), host
        assert internet.connected == []
        # The other ways not to open.
        assert client.open(20, "nowhere.test") == (FAILED, bytes((NOT_FOUND,)))
        assert client.open(21, "closed.test") == (FAILED, bytes((REFUSED,)))
        assert client.open(22, "lost.test") == (FAILED, bytes((UNREACHABLE,)))
        # And a listed host that is fine still opens after all of that.
        assert client.open(23, "echo.test")[0] == OPENED
    counters = app.state.metrics.snapshot()["counters"]
    assert (counters["stream_address_refusals"], counters["stream_host_denials"]) == (6, 2)


def test_neither_end_sends_more_than_it_was_given_credit_for(tmp_path, internet):
    app = relay_app(tmp_path, internet)
    with session(app) as client:
        client.handshake()
        # The relay sends only what the client granted.
        assert client.open(1, "flood.test", credit=0)[0] == OPENED
        client.send(frames.encode(DATA, 1, b"50000\n"))
        client.send(frames.encode_number(CREDIT, 1, 1000))
        got, _ = client.read(1, count=1000, regrant=False)
        assert len(got) == 1000
        # Nothing more is on its way: the next thing the relay says is its answer to something new.
        assert client.open(2, "example.org") == (FAILED, bytes((DENIED,)))
        client.send(frames.encode_number(CREDIT, 1, 49_000))
        rest, stopped = client.read(1, regrant=False)
        assert len(rest) == 49_000 and stopped == (END, b"")


def test_a_client_that_sends_beyond_its_credit_loses_the_stream(tmp_path, internet):
    """Checked on a session directly: end to end, credit handed back in flight makes the moment unrepeatable."""
    from streams.relay import StreamRelay, StreamSession, _Stream
    from streams.usage import Usage

    async def check():
        relay = StreamRelay(parse_policy({"enabled": True, "allow": [{"host": "echo.test", "ports": [80]}]}),
                            node_id="test", usage=Usage(None), resolve=internet.resolve, connect=internet.connect)
        sent = []

        async def send(frame):
            sent.append(frames.decode(frame))
        session = StreamSession(relay, send, "prid:test", "203.0.113.9")
        try:
            for number, opened, take, size in ((1, True, 10, 11), (2, False, 0, 1)):
                stream = session.streams[number] = _Stream(number, "echo.test", 80, relay.clock())
                stream.opened, stream.take = opened, take
                await session.frame(frames.encode(DATA, number, b"z" * size))
                assert sent[-1] == (RESET, number, bytes((PROTOCOL_ERROR,))), (number, sent)
                assert number not in session.streams
            # Within its credit, the bytes are taken and the credit goes down by as much.
            stream = session.streams[3] = _Stream(3, "echo.test", 80, relay.clock())
            stream.opened, stream.take = True, 10
            await session.frame(frames.encode(DATA, 3, b"z" * 10))
            assert stream.take == 0 and stream.outbox.get_nowait() == b"z" * 10 and 3 in session.streams
        finally:
            await session.close()
    asyncio.run(check())


def test_a_client_that_breaks_the_protocol_loses_the_session(tmp_path, internet):
    app = relay_app(tmp_path, internet)
    for bad in (frames.encode_number(OPENED, 9, 5), frames.encode(99, 1), b"\x04"):
        with session(app) as client:
            client.handshake()
            client.send(bad)
            with pytest.raises(WebSocketDisconnect):
                client.ws.receive_bytes()
    # A stream number may not be used twice, nor go backwards.
    with session(app) as client:
        client.handshake()
        assert client.open(5, "echo.test")[0] == OPENED
        client.send(frames.encode_open(5, "echo.test", 80))
        with pytest.raises(WebSocketDisconnect):
            while True:
                client.ws.receive_bytes()
    assert app.state.stream_relay.session_count == 0


def test_the_daily_limit_stops_a_passport_and_still_holds_after_a_restart(tmp_path, internet):
    limits = {"bytesPerDayPerPassport": 60_000}
    device = Device()
    app = relay_app(tmp_path, internet, limits=limits)
    with session(app, device) as client:
        client.handshake()
        assert client.ready["payload"]["bytesLeftToday"] == 60_000
        assert client.open(1, "flood.test")[0] == OPENED
        client.send(frames.encode(DATA, 1, b"500000\n"))
        got, stopped = client.read(1)
        assert stopped == (RESET, bytes((LIMIT,))), stopped
        assert 40_000 <= len(got) <= 60_000 + frames.MAX_DATA, len(got)
        assert client.open(2, "echo.test") == (FAILED, bytes((LIMIT,)))
    # The process stops and starts again, with the same file.
    again = relay_app(tmp_path, internet, limits=limits)
    assert again.state.stream_relay is not app.state.stream_relay
    with session(again, device) as client:
        client.handshake()
        assert client.ready["payload"]["bytesLeftToday"] == 0
        assert client.open(1, "echo.test") == (FAILED, bytes((LIMIT,)))
    # Another Passport is not stopped by the first one's use.
    with session(again) as client:
        client.handshake()
        assert client.open(1, "echo.test")[0] == OPENED


def test_the_limit_for_one_address_covers_every_passport_that_comes_from_it(tmp_path, internet):
    app = relay_app(tmp_path, internet, limits={"bytesPerDayPerAddress": 30_000})
    with session(app) as client:
        client.handshake()
        assert client.open(1, "flood.test")[0] == OPENED
        client.send(frames.encode(DATA, 1, b"500000\n"))
        assert client.read(1)[1] == (RESET, bytes((LIMIT,)))
    with session(app) as client:                 # a fresh Passport, the same address
        client.handshake()
        assert client.open(1, "echo.test") == (FAILED, bytes((LIMIT,)))


@pytest.mark.parametrize("field", ["bytesPerDayPerPassport", "bytesPerDayPerAddress", "bytesPerDayGlobal"])
def test_two_streams_share_the_exact_daily_boundary(tmp_path, internet, field):
    app = relay_app(tmp_path, internet, limits={field: 75})
    with session(app) as client:
        client.handshake()
        for stream in (1, 2):
            assert client.open(stream, "echo.test", credit=0)[0] == OPENED
        for stream in (1, 2):
            client.send(frames.encode(DATA, stream, b"x" * 50))
        replies = [client.frame(), client.frame()]
        assert {number for _, number, _ in replies} == {1, 2}
        assert {(kind, payload) for kind, _, payload in replies} == {
            (RESET, bytes([LIMIT])), (CREDIT, (50).to_bytes(4, "big"))}
        assert app.state.stream_relay.usage.used(TOTAL) == 75


def test_streams_and_sessions_are_capped(tmp_path, internet):
    app = relay_app(tmp_path, internet, limits={"streamsPerSession": 2, "sessionsPerPassport": 1, "opensPerMinutePerPassport": 4})
    device = Device()
    with TestClient(app) as http:
        with http.websocket_connect("/v3/streams") as ws:
            client = Client(app, ws, device).handshake()
            assert client.open(1, "silent.test")[0] == OPENED
            assert client.open(2, "silent.test")[0] == OPENED
            assert client.open(3, "silent.test") == (FAILED, bytes((LIMIT,)))
            # A second session for the same Passport is turned away while the first is open.
            with http.websocket_connect("/v3/streams") as second_ws:
                second = Client(app, second_ws, device)
                challenge = second.hello()
                message = proof_message(challenge["payload"]["nodeId"], bytes.fromhex(challenge["payload"]["challengeHex"]))
                second_ws.send_json({"protocol": PROTOCOL, "type": "PROVE", "payload": {"signatureHex": sign_hex(device.key, message)}})
                assert second_ws.receive_json()["payload"]["code"] == "capacity"
            # Resetting a stream makes room for another, until the opens of this minute are used up.
            client.send(frames.encode_reason(RESET, 1, BROKEN))
            assert client.open(4, "silent.test")[0] == OPENED      # the third open counted this minute (the refused one did not count)
            client.send(frames.encode_reason(RESET, 2, BROKEN))
            assert client.open(5, "silent.test")[0] == OPENED      # the fourth
            client.send(frames.encode_reason(RESET, 4, BROKEN))
            assert client.open(6, "silent.test") == (FAILED, bytes((LIMIT,)))
        for _ in range(100):
            if app.state.stream_relay.session_count == 0:
                break
            time.sleep(0.02)
    assert app.state.stream_relay.session_count == 0


def test_a_stream_that_carries_nothing_is_reset(tmp_path, internet):
    app = relay_app(tmp_path, internet)
    app.state.stream_relay.policy.limits["idleSeconds"] = 1
    with session(app) as client:
        client.handshake()
        assert client.open(1, "silent.test")[0] == OPENED
        started = time.monotonic()
        assert client.frame() == (RESET, 1, bytes((IDLE,)))
        assert 0.9 <= time.monotonic() - started < 6


def test_when_the_client_goes_its_connections_go_with_it(tmp_path, internet):
    app = relay_app(tmp_path, internet)
    with TestClient(app) as http:
        with http.websocket_connect("/v3/streams") as ws:
            client = Client(app, ws, Device()).handshake()
            assert client.open(1, "silent.test")[0] == OPENED
            assert client.open(2, "echo.test")[0] == OPENED
            assert _open_streams(app) == 2
        for _ in range(100):
            if app.state.stream_relay.session_count == 0:
                break
            time.sleep(0.02)
        assert app.state.stream_relay.session_count == 0 and _open_streams(app) == 0
