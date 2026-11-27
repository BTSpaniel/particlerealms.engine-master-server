# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

import asyncio
import http.client
import json
from pathlib import Path
import ssl
import threading
import time
import traceback

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

import app.turn as turn_module
from app.config import Config
from app.main import create_app
from app.metrics import Metrics
from app.protocol import PROTOCOL_VERSIONS
from app.turn import (
    CLOUDFLARE_TURN_HOST,
    CLOUDFLARE_TURN_RESPONSE_BYTES,
    CloudflareTurnHttpResponse,
    CloudflareTurnHttpTransport,
    CloudflareTurnProvider,
    LegacyTurnProvider,
    TurnCredentialIssuer,
    TurnUnavailableError,
    _parse_cloudflare_response,
)


KEY_ID = "key_id-0123456789abcdef012345678"
API_TOKEN = "T" * 64
PUBLIC_KEY_1 = (b"\x04" + b"\x11" * 64).hex()
PUBLIC_KEY_2 = (b"\x04" + b"\x22" * 64).hex()


def _cloudflare_config(**overrides):
    values = {
        "cloudflare_turn_key_id": KEY_ID,
        "cloudflare_turn_api_token": API_TOKEN,
        "turn_ttl_seconds": 600,
        "cloudflare_turn_timeout_seconds": 1.0,
    }
    values.update(overrides)
    return Config(**values)


def _cloudflare_body(
    *,
    username="managed-user",
    credential="managed-credential",
    turn_urls=None,
):
    return json.dumps({
        "iceServers": [
            {
                "urls": [
                    "stun:stun.cloudflare.com:3478",
                    "stun:stun.cloudflare.com:53",
                ],
            },
            {
                "urls": turn_urls or [
                    "turn:turn.cloudflare.com:3478?transport=udp",
                    "turn:turn.cloudflare.com:53?transport=udp",
                    "turn:turn.cloudflare.com:3478?transport=tcp",
                    "turn:turn.cloudflare.com:80?transport=tcp",
                    "turns:turn.cloudflare.com:5349?transport=tcp",
                    "turns:turn.cloudflare.com:443?transport=tcp",
                ],
                "username": username,
                "credential": credential,
            },
        ],
    }, separators=(",", ":")).encode("utf-8")


def _response(*, status=201, body=None, content_type="application/json"):
    return CloudflareTurnHttpResponse(
        status=status,
        content_type=content_type,
        body=_cloudflare_body() if body is None else body,
    )


def test_cloudflare_accepts_documented_udp443_without_accepting_arbitrary_urls():
    urls = [
        "turn:turn.cloudflare.com:3478?transport=udp",
        "turn:turn.cloudflare.com:443?transport=udp",
        "turns:turn.cloudflare.com:443?transport=tcp",
    ]
    parsed = _parse_cloudflare_response(_response(body=_cloudflare_body(turn_urls=urls)), expires_at=1000)
    assert parsed["iceServers"][0]["urls"] == urls
    with pytest.raises(TurnUnavailableError):
        _parse_cloudflare_response(_response(body=_cloudflare_body(turn_urls=urls + ["turn:attacker.example:443?transport=udp"])), expires_at=1000)


@pytest.mark.parametrize("change", ["valid", "http-403", "unknown-stun-host", "unknown-stun-port", "stun-in-auth", "no-udp", "no-tls"])
def test_managed_turn_current_provider_response_in_master_and_preflight(change, monkeypatch, capsys):
    document = json.loads(_cloudflare_body())
    stun, relay = document["iceServers"]
    stun["urls"][1] = "stun:stun.cloudflare.com:443"
    relay["urls"][1] = "turn:turn.cloudflare.com:443?transport=udp"
    if change == "unknown-stun-host":
        stun["urls"][1] = "stun:other.example:443"
    elif change == "unknown-stun-port":
        stun["urls"][1] = "stun:stun.cloudflare.com:444"
    elif change == "stun-in-auth":
        relay["urls"].append(stun["urls"][1])
    elif change == "no-udp":
        relay["urls"].remove("turn:turn.cloudflare.com:3478?transport=udp")
    elif change == "no-tls":
        relay["urls"].remove("turns:turn.cloudflare.com:443?transport=tcp")

    response = _response(status=403 if change == "http-403" else 201, body=json.dumps(document).encode())
    requests = []

    def generate(self, **kwargs):
        requests.append(kwargs)
        return response

    monkeypatch.setattr(CloudflareTurnHttpTransport, "generate", generate)
    path = Path(__file__).resolve().parents[1] / "deployment/realm-network-v3/scripts/preflight.sh"
    script = path.read_text(encoding="utf-8")
    start = script.index("try:\n    response = CloudflareTurnHttpTransport().generate(")
    end = script.index('\nPY\n', start)
    check = compile("\n" * script.count("\n", 0, start) + script[start:end], str(path), "exec")
    preflight = {
        "CloudflareTurnHttpTransport": CloudflareTurnHttpTransport, "_parse_cloudflare_response": _parse_cloudflare_response,
        "TurnUnavailableError": TurnUnavailableError, "time": time,
        "key_id": KEY_ID, "token": API_TOKEN, "ttl": 600, "timeout": 5,
    }
    if change == "valid":
        result = _parse_cloudflare_response(response, expires_at=1000)
        assert result["iceServers"] == [relay]
        exec(check, preflight)
    else:
        with pytest.raises(TurnUnavailableError):
            _parse_cloudflare_response(response, expires_at=1000)
        message = "HTTP 403" if change == "http-403" else "validation failed"
        with pytest.raises(SystemExit, match=message):
            exec(check, preflight)
    assert requests == [dict(key_id=KEY_ID, api_token=API_TOKEN, ttl_seconds=600, timeout_seconds=5)]
    stdout, stderr = capsys.readouterr()
    assert API_TOKEN not in stdout + stderr and relay["credential"] not in stdout + stderr


@pytest.mark.parametrize("provider", ["coturn", "direct"])
def test_explicit_provider_does_not_call_unused_cloudflare(provider):
    config = _cloudflare_config(
        turn_provider=provider,
        turn_urls_json='["turn:owned.example:3478?transport=udp","turns:owned.example:443?transport=tcp"]',
        turn_shared_secret="owned-test-secret-with-enough-entropy",
    )
    transport = StubTransport(error=AssertionError("unused provider was contacted"))

    async def scenario():
        issuer = TurnCredentialIssuer(config, transport)
        try:
            return await issuer.issue(PUBLIC_KEY_1, now=1000)
        finally:
            await issuer.close()

    credentials = asyncio.run(scenario())
    assert transport.calls == []
    assert turn_module.effective_turn_provider(config) == provider
    if provider == "coturn":
        assert credentials["iceServers"][0]["urls"][0].startswith("turn:owned.example:")
        assert credentials["expiresAt"] == 1600
    else:
        assert credentials["relayAvailable"] is False


def test_explicit_coturn_does_not_fall_back_to_static_ice_when_secret_expires(monkeypatch):
    monkeypatch.setattr(turn_module.time, "time", lambda: 50)
    config = Config(
        turn_provider="coturn", turn_urls_json='["turn:owned.example:3478"]',
        turn_shared_secrets_json=json.dumps([{"id": "old", "secret": "expired-secret-material-at-least-32-bytes", "activatesAt": 0, "expiresAt": 100}]),
        turn_servers_json='[{"urls":"turn:static.example:3478","username":"u","credential":"c"}]',
    )
    with pytest.raises(TurnUnavailableError):
        asyncio.run(TurnCredentialIssuer(config).issue(PUBLIC_KEY_1, now=1000))


@pytest.mark.parametrize("secret", ["short", "replace-with-the-coturn-static-auth-secret", "unsafe secret material with spaces!"])
def test_explicit_coturn_rejects_unsafe_secret_at_startup(secret):
    with pytest.raises(ValueError):
        TurnCredentialIssuer(Config(turn_provider="coturn", turn_urls_json='["turn:owned.example:3478"]', turn_shared_secret=secret))


def test_rotating_credentials_never_outlive_their_server_secret(monkeypatch):
    monkeypatch.setattr(turn_module.time, "time", lambda: 50)
    config = Config(turn_provider="coturn", turn_urls_json='["turn:owned.example:3478"]', turn_shared_secrets_json=json.dumps([
        {"id": "new", "secret": "a-secure-generated-secret-32-bytes-minimum", "activatesAt": 10, "expiresAt": 100},
    ]))
    result = asyncio.run(TurnCredentialIssuer(config).issue(PUBLIC_KEY_1, now=50))
    assert result["expiresAt"] == 100
    assert result["iceServers"][0]["username"].startswith("100:")


class StubTransport:
    def __init__(self, result=None, error=None):
        self.result = result or _response()
        self.error = error
        self.calls = []

    def generate(self, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.result


class BlockingTransport(StubTransport):
    def __init__(self):
        super().__init__()
        self.started = threading.Event()
        self.release = threading.Event()
        self._guard = threading.Lock()

    def generate(self, **kwargs):
        with self._guard:
            self.calls.append(kwargs)
        self.started.set()
        self.release.wait(timeout=5)
        return self.result


@pytest.mark.parametrize("overrides", [
    {"cloudflare_turn_key_id": KEY_ID, "cloudflare_turn_api_token": ""},
    {"cloudflare_turn_key_id": "", "cloudflare_turn_api_token": API_TOKEN},
    {"cloudflare_turn_key_id": "x" * 31, "cloudflare_turn_api_token": API_TOKEN},
    {"cloudflare_turn_key_id": "/" * 32, "cloudflare_turn_api_token": API_TOKEN},
    {"cloudflare_turn_key_id": KEY_ID, "cloudflare_turn_api_token": "x" * 63},
    {"cloudflare_turn_key_id": KEY_ID, "cloudflare_turn_api_token": " " * 64},
    {
        "cloudflare_turn_key_id": KEY_ID,
        "cloudflare_turn_api_token": API_TOKEN,
        "turn_ttl_seconds": 299,
    },
    {
        "cloudflare_turn_key_id": KEY_ID,
        "cloudflare_turn_api_token": API_TOKEN,
        "cloudflare_turn_timeout_seconds": 0.09,
    },
    {
        "cloudflare_turn_key_id": KEY_ID,
        "cloudflare_turn_api_token": API_TOKEN,
        "cloudflare_turn_timeout_seconds": 15.01,
    },
])
def test_cloudflare_configuration_rejects_partial_or_unsafe_values(overrides):
    with pytest.raises(ValueError):
        Config(**overrides)


def test_cloudflare_configuration_pair_is_atomic_and_token_repr_is_redacted():
    config = _cloudflare_config()
    assert config.cloudflare_turn_key_id == KEY_ID
    assert config.cloudflare_turn_api_token == API_TOKEN
    assert API_TOKEN not in repr(config)
    assert Config(turn_ttl_seconds=60).turn_ttl_seconds == 60


def test_turn_disabled_requires_a_real_boolean():
    with pytest.raises(ValueError, match="turn_disabled must be a boolean"):
        Config(turn_disabled="true")


def test_http_transport_uses_only_the_fixed_official_request_contract():
    captured = {}

    class FakeResponse:
        status = 201

        def __init__(self):
            self.sent = False

        def getheader(self, name, default=None):
            return {
                "Content-Type": "application/json; charset=utf-8",
                "Content-Length": str(len(_cloudflare_body())),
            }.get(name, default)

        def read1(self, amount):
            captured.setdefault("read_amounts", []).append(amount)
            if self.sent:
                return b""
            self.sent = True
            return _cloudflare_body()

    class FakeConnection:
        def __init__(self, host, **kwargs):
            captured["host"] = host
            captured["connection"] = kwargs

        def connect(self):
            pass

        def request(self, method, path, *, body, headers):
            captured["request"] = (method, path, body, headers)

        def getresponse(self):
            return FakeResponse()

        def close(self):
            captured["closed"] = True

    transport = CloudflareTurnHttpTransport(connection_factory=FakeConnection)
    response = transport.generate(
        key_id=KEY_ID,
        api_token=API_TOKEN,
        ttl_seconds=600,
        timeout_seconds=5.0,
    )
    method, path, body, headers = captured["request"]
    assert captured["host"] == CLOUDFLARE_TURN_HOST
    assert captured["connection"]["port"] == 443
    assert captured["connection"]["timeout"] == 5.0
    context = captured["connection"]["context"]
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    assert method == "POST"
    assert path == f"/v1/turn/keys/{KEY_ID}/credentials/generate-ice-servers"
    assert json.loads(body) == {"ttl": 600}
    assert headers == {
        "Authorization": f"Bearer {API_TOKEN}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    assert captured["read_amounts"][0] == 4096
    assert captured["closed"] is True
    assert response.status == 201


def test_http_transport_fails_closed_on_network_errors_without_exposing_token():
    class FailingConnection:
        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            pass

        def request(self, *args, **kwargs):
            raise TimeoutError(f"upstream rejected {API_TOKEN}")

        def close(self):
            pass

    transport = CloudflareTurnHttpTransport(connection_factory=FailingConnection)
    with pytest.raises(TurnUnavailableError) as raised:
        transport.generate(
            key_id=KEY_ID,
            api_token=API_TOKEN,
            ttl_seconds=600,
            timeout_seconds=1,
        )
    assert API_TOKEN not in str(raised.value)
    formatted = "".join(traceback.format_exception(raised.value))
    assert API_TOKEN not in formatted


@pytest.mark.parametrize("headers", [
    {"Content-Length": "many"}, {"Content-Length": "-1"},
    {"Content-Length": str(CLOUDFLARE_TURN_RESPONSE_BYTES + 1)}, {"Content-Encoding": "gzip"},
])
def test_http_transport_rejects_unsafe_response_headers(headers):
    class FakeResponse:
        status = 201

        def getheader(self, name, default=None):
            return headers.get(name, default)

        def read(self, amount):
            return b"{}"

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    with pytest.raises(TurnUnavailableError):
        CloudflareTurnHttpTransport(connection_factory=FakeConnection).generate(
            key_id=KEY_ID,
            api_token=API_TOKEN,
            ttl_seconds=600,
            timeout_seconds=1,
        )


def test_http_transport_caps_an_undeclared_streaming_body():
    remaining = [CLOUDFLARE_TURN_RESPONSE_BYTES + 1]

    class FakeResponse:
        status = 201

        def getheader(self, name, default=None):
            return "application/json" if name == "Content-Type" else default

        def read1(self, amount):
            if remaining[0] <= 0:
                return b""
            size = min(amount, remaining[0])
            remaining[0] -= size
            return b"x" * size

    class FakeConnection:
        sock = None

        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    with pytest.raises(TurnUnavailableError):
        CloudflareTurnHttpTransport(connection_factory=FakeConnection).generate(
            key_id=KEY_ID,
            api_token=API_TOKEN,
            ttl_seconds=600,
            timeout_seconds=1,
        )


def test_http_transport_does_not_follow_or_read_redirect_bodies():
    read_attempted = []

    class RedirectResponse:
        status = 302

        def getheader(self, name, default=None):
            return "https://evil.example/" if name == "Location" else default

        def read1(self, amount):
            read_attempted.append(amount)
            raise AssertionError("redirect body must not be read")

    class FakeConnection:
        sock = None

        def __init__(self, *args, **kwargs):
            pass

        def connect(self):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return RedirectResponse()

        def close(self):
            pass

    response = CloudflareTurnHttpTransport(connection_factory=FakeConnection).generate(
        key_id=KEY_ID,
        api_token=API_TOKEN,
        ttl_seconds=600,
        timeout_seconds=1,
    )
    assert response.status == 302 and response.body == b""
    assert read_attempted == []


def test_http_transport_deadline_aborts_a_drip_response():
    aborted = threading.Event()

    class FakeSocket:
        def settimeout(self, value):
            pass

        def shutdown(self, how):
            aborted.set()

    class DripResponse:
        status = 201

        def getheader(self, name, default=None):
            return "application/json" if name == "Content-Type" else default

        def read1(self, amount):
            if not aborted.wait(timeout=1):
                raise AssertionError("transport deadline did not abort the response")
            raise OSError("connection aborted")

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            self.sock = FakeSocket()

        def connect(self):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return DripResponse()

        def close(self):
            aborted.set()

    started = time.monotonic()
    with pytest.raises(TurnUnavailableError):
        CloudflareTurnHttpTransport(connection_factory=FakeConnection).generate(
            key_id=KEY_ID,
            api_token=API_TOKEN,
            ttl_seconds=600,
            timeout_seconds=0.1,
        )
    assert time.monotonic() - started < 0.5


def test_http_transport_abort_before_send_never_reopens_connection():
    class Connection(http.client.HTTPConnection):
        connects = 0

        def connect(self):
            self.connects += 1

        def request(self, *args, **kwargs):
            self.sock = None  # Timer closes the socket immediately before send.
            return super().request(*args, **kwargs)

    connection = Connection("127.0.0.1")
    transport = CloudflareTurnHttpTransport(connection_factory=lambda *_args, **_kwargs: connection)
    with pytest.raises(TurnUnavailableError):
        transport.generate(key_id=KEY_ID, api_token=API_TOKEN, ttl_seconds=600, timeout_seconds=1)
    assert connection.connects == 1


def test_cloudflare_response_filters_stun_and_port_53_and_preserves_expiry():
    payload = _parse_cloudflare_response(_response(), expires_at=1600)
    assert payload == {
        "iceServers": [{
            "urls": [
                "turn:turn.cloudflare.com:3478?transport=udp",
                "turn:turn.cloudflare.com:3478?transport=tcp",
                "turn:turn.cloudflare.com:80?transport=tcp",
                "turns:turn.cloudflare.com:5349?transport=tcp",
                "turns:turn.cloudflare.com:443?transport=tcp",
            ],
            "username": "managed-user",
            "credential": "managed-credential",
        }],
        "expiresAt": 1600,
    }


@pytest.mark.parametrize("response", [
    _response(status=200),
    _response(status=302),
    _response(status=401),
    _response(status=403),
    _response(status=429),
    _response(status=500),
    _response(content_type="text/plain"),
    _response(body=b'{"iceServers":[],"iceServers":[]}'),
    _response(body=b'{"iceServers":[],"extra":true}'),
    _response(body=b'{"iceServers":"many"}'),
    _response(body=b'{"iceServers":[{"urls":[]}]}'),
    _response(body=b'{"iceServers":[{"urls":["stun:stun.cloudflare.com:3478"]}]}'),
])
def test_cloudflare_response_status_and_schema_fail_closed(response):
    with pytest.raises(TurnUnavailableError):
        _parse_cloudflare_response(response, expires_at=1600)


@pytest.mark.parametrize("malicious_url", [
    "turn:turn.cloudflare.com.evil.example:3478?transport=udp",
    "turn:turn.cloudflare.com:3478?transport=udp&extra=true",
    "turn:user@turn.cloudflare.com:3478?transport=udp",
    "turn:turn.cloudflare.com:3478?transport=udp#fragment",
    "turns:turn.cloudflare.com:443?transport=udp",
    "https://turn.cloudflare.com/",
])
def test_cloudflare_response_rejects_url_lookalikes_and_extra_components(malicious_url):
    with pytest.raises(TurnUnavailableError):
        _parse_cloudflare_response(
            _response(body=_cloudflare_body(turn_urls=[malicious_url])),
            expires_at=1600,
        )


@pytest.mark.parametrize("incomplete_urls", [
    ["turn:turn.cloudflare.com:3478?transport=udp"],
    ["turns:turn.cloudflare.com:443?transport=tcp"],
    [
        "turn:turn.cloudflare.com:3478?transport=udp",
        "turn:turn.cloudflare.com:3478?transport=udp",
        "turns:turn.cloudflare.com:443?transport=tcp",
    ],
])
def test_cloudflare_response_requires_core_udp_and_tls_paths_without_duplicates(incomplete_urls):
    with pytest.raises(TurnUnavailableError):
        _parse_cloudflare_response(
            _response(body=_cloudflare_body(turn_urls=incomplete_urls)),
            expires_at=1600,
        )


@pytest.mark.parametrize("username,credential", [
    ("", "credential"),
    ("username", ""),
    ("user\nname", "credential"),
    ("username", "credential\rsecret"),
    ("x" * 513, "credential"),
])
def test_cloudflare_response_rejects_unbounded_or_control_credentials(username, credential):
    with pytest.raises(TurnUnavailableError):
        _parse_cloudflare_response(
            _response(body=_cloudflare_body(username=username, credential=credential)),
            expires_at=1600,
        )


def test_cloudflare_provider_request_contract_and_identity_isolated_cache():
    transport = StubTransport()

    async def scenario():
        issuer = TurnCredentialIssuer(_cloudflare_config(), transport)
        first = await issuer.issue(PUBLIC_KEY_1, now=1000)
        first["iceServers"][0]["username"] = "mutated"
        second = await issuer.issue(PUBLIC_KEY_1, now=1001)
        third = await issuer.issue(PUBLIC_KEY_2, now=1001)
        await issuer.close()
        return second, third

    second, third = asyncio.run(scenario())
    assert second["iceServers"][0]["username"] == "managed-user"
    assert third["iceServers"][0]["username"] == "managed-user"
    assert second["expiresAt"] == 1600
    assert len(transport.calls) == 2
    assert transport.calls[0]["key_id"] == KEY_ID
    assert transport.calls[0]["api_token"] == API_TOKEN
    assert transport.calls[0]["ttl_seconds"] == 600
    assert 0 < transport.calls[0]["timeout_seconds"] <= 1.0


def test_cloudflare_cache_refreshes_at_the_ninety_second_margin():
    transport = StubTransport()
    monotonic = [0.0]

    async def scenario():
        provider = CloudflareTurnProvider(
            _cloudflare_config(),
            transport,
            wall_clock=lambda: 1000,
            monotonic_clock=lambda: monotonic[0],
        )
        await provider.issue(PUBLIC_KEY_1)
        monotonic[0] = 509.0
        await provider.issue(PUBLIC_KEY_1)
        monotonic[0] = 510.0
        await provider.issue(PUBLIC_KEY_1)
        await provider.close()

    asyncio.run(scenario())
    assert len(transport.calls) == 2


def test_cloudflare_cache_rejects_wall_clock_expired_payloads():
    transport = StubTransport()
    monotonic = [0.0]

    async def scenario():
        provider = CloudflareTurnProvider(
            _cloudflare_config(),
            transport,
            monotonic_clock=lambda: monotonic[0],
        )
        await provider.issue(PUBLIC_KEY_1, now=1000)
        monotonic[0] = 1.0
        refreshed = await provider.issue(PUBLIC_KEY_1, now=1600)
        await provider.close()
        return refreshed

    refreshed = asyncio.run(scenario())
    assert refreshed["expiresAt"] == 2200
    assert len(transport.calls) == 2


def test_cloudflare_provider_records_only_unlabelled_aggregate_metrics():
    transport = StubTransport()
    metrics = Metrics()

    async def scenario():
        provider = CloudflareTurnProvider(_cloudflare_config(), transport, metrics=metrics)
        await provider.issue(PUBLIC_KEY_1)
        await provider.issue(PUBLIC_KEY_1)
        await provider.close()

    asyncio.run(scenario())
    snapshot = metrics.snapshot()
    assert snapshot["counters"]["cloudflare_turn_provider_requests"] == 1
    assert snapshot["counters"]["cloudflare_turn_provider_successes"] == 1
    assert snapshot["counters"]["cloudflare_turn_cache_misses"] == 1
    assert snapshot["counters"]["cloudflare_turn_cache_hits"] == 1
    assert len(snapshot["samples"]["cloudflare_turn_provider_latency_seconds"]) == 1


def test_cloudflare_cache_is_lru_bounded(monkeypatch):
    monkeypatch.setattr(turn_module, "CLOUDFLARE_TURN_CACHE_ENTRIES", 2)
    transport = StubTransport()
    public_keys = [
        (b"\x04" + bytes([value]) * 64).hex()
        for value in (1, 2, 3)
    ]

    async def scenario():
        provider = CloudflareTurnProvider(_cloudflare_config(), transport)
        for public_key in public_keys:
            await provider.issue(public_key)
        await provider.issue(public_keys[0])
        await provider.close()

    asyncio.run(scenario())
    assert len(transport.calls) == 4


def test_cloudflare_singleflight_coalesces_only_the_same_identity():
    transport = BlockingTransport()

    async def scenario():
        provider = CloudflareTurnProvider(_cloudflare_config(), transport)
        first = asyncio.create_task(provider.issue(PUBLIC_KEY_1))
        second = asyncio.create_task(provider.issue(PUBLIC_KEY_1))
        await asyncio.wait_for(asyncio.to_thread(transport.started.wait), timeout=1)
        await asyncio.sleep(0.02)
        assert len(transport.calls) == 1
        transport.release.set()
        results = await asyncio.gather(first, second)
        await provider.close()
        return results

    results = asyncio.run(scenario())
    assert results[0] == results[1]
    assert len(transport.calls) == 1


def test_cancelled_waiter_does_not_cancel_shared_credential_request():
    transport = BlockingTransport()

    async def scenario():
        provider = CloudflareTurnProvider(_cloudflare_config(), transport)
        cancelled = asyncio.create_task(provider.issue(PUBLIC_KEY_1))
        await asyncio.wait_for(asyncio.to_thread(transport.started.wait), timeout=1)
        survivor = asyncio.create_task(provider.issue(PUBLIC_KEY_1))
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        transport.release.set()
        result = await survivor
        await provider.close()
        return result

    result = asyncio.run(scenario())
    assert result["iceServers"][0]["username"] == "managed-user"
    assert len(transport.calls) == 1


def test_timed_out_threads_keep_concurrency_slots_until_they_really_finish():
    transport = BlockingTransport()
    config = _cloudflare_config(cloudflare_turn_timeout_seconds=0.1)
    identities = [
        (b"\x04" + value.to_bytes(2, "big") * 32).hex()
        for value in range(1, 10)
    ]

    async def scenario():
        provider = CloudflareTurnProvider(config, transport)
        first_wave = [asyncio.create_task(provider.issue(key)) for key in identities[:8]]
        deadline = time.monotonic() + 1
        while len(transport.calls) < 8 and time.monotonic() < deadline:
            await asyncio.sleep(0.005)
        assert len(transport.calls) == 8
        results = await asyncio.gather(*first_wave, return_exceptions=True)
        assert all(isinstance(result, TurnUnavailableError) for result in results)
        ninth = await asyncio.gather(provider.issue(identities[8]), return_exceptions=True)
        assert isinstance(ninth[0], TurnUnavailableError)
        assert len(transport.calls) == 8
        transport.release.set()
        await provider.close()

    asyncio.run(scenario())


def test_cloudflare_failure_never_falls_back_to_configured_legacy_credentials():
    config = _cloudflare_config(
        turn_shared_secret="local-shared-secret",
        turn_urls_json='["turn:local.example:3478"]',
        turn_servers_json='[{"urls":"turn:static.example:3478","username":"u","credential":"c"}]',
    )
    transport = StubTransport(error=OSError("offline"))

    async def scenario():
        issuer = TurnCredentialIssuer(config, transport)
        with pytest.raises(TurnUnavailableError):
            await issuer.issue(PUBLIC_KEY_1)
        await issuer.close()

    asyncio.run(scenario())
    assert len(transport.calls) == 1


def test_explicit_direct_mode_never_contacts_configured_turn_providers():
    config = _cloudflare_config(
        turn_disabled=True,
        turn_shared_secret="local-shared-secret",
        turn_urls_json='["turn:local.example:3478"]',
        turn_servers_json='[{"urls":"turn:static.example:3478","username":"u","credential":"c"}]',
    )
    transport = StubTransport(error=AssertionError("provider must not be contacted"))

    async def scenario():
        issuer = TurnCredentialIssuer(config, transport)
        first = await issuer.issue(PUBLIC_KEY_1, now=1000)
        first["iceServers"][0]["urls"].append("stun:attacker.invalid:3478")
        second = await issuer.issue(PUBLIC_KEY_2, now=1000)
        await issuer.close()
        return second

    assert asyncio.run(scenario()) == {
        "iceServers": [{"urls": [
            "stun:stun.cloudflare.com:3478",
            "stun:stun.l.google.com:19302",
        ]}],
        "expiresAt": 1600,
        "relayAvailable": False,
        "mode": "direct",
    }
    assert transport.calls == []


def test_legacy_static_provider_output_remains_unchanged():
    servers = [{"urls": "turns:turn.example:5349", "username": "u", "credential": "c"}]

    async def scenario():
        provider = LegacyTurnProvider(Config(turn_servers_json=json.dumps(servers)))
        result = await provider.issue(PUBLIC_KEY_1, now=1000)
        await provider.close()
        return result

    assert asyncio.run(scenario()) == {"iceServers": servers, "expiresAt": 1600}


def _identity():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return public_raw


def _admit(client, public_raw):
    response = client.post("/v2/admission", json={
        "publicKeyHex": public_raw.hex(),
        "nonce": "0123456789abcdef",
        "protocol": PROTOCOL_VERSIONS["SESSION_V2"],
    })
    assert response.status_code == 200
    return response.json()["grant"]


def test_v2_turn_route_awaits_managed_provider_and_returns_filtered_credentials(monkeypatch):
    monkeypatch.setattr(
        CloudflareTurnHttpTransport,
        "generate",
        lambda self, **kwargs: _response(),
    )
    with TestClient(create_app(_cloudflare_config())) as client:
        public_raw = _identity()
        grant = _admit(client, public_raw)
        response = client.post("/v2/turn", json={
            "grant": grant,
            "publicKeyHex": public_raw.hex(),
        })
    assert response.status_code == 200
    assert response.json()["iceServers"][0]["urls"] == [
        "turn:turn.cloudflare.com:3478?transport=udp",
        "turn:turn.cloudflare.com:3478?transport=tcp",
        "turn:turn.cloudflare.com:80?transport=tcp",
        "turns:turn.cloudflare.com:5349?transport=tcp",
        "turns:turn.cloudflare.com:443?transport=tcp",
    ]


def test_v2_turn_route_maps_all_upstream_failures_to_generic_retryable_503(monkeypatch):
    def fail(self, **kwargs):
        raise OSError(f"provider leaked {API_TOKEN}")

    monkeypatch.setattr(CloudflareTurnHttpTransport, "generate", fail)
    with TestClient(create_app(_cloudflare_config())) as client:
        public_raw = _identity()
        grant = _admit(client, public_raw)
        response = client.post("/v2/turn", json={
            "grant": grant,
            "publicKeyHex": public_raw.hex(),
        })
    assert response.status_code == 503
    assert response.json() == {"detail": "TURN is unavailable"}
    assert response.headers["retry-after"] == "1"
    assert API_TOKEN not in response.text


def test_v2_explicit_direct_mode_is_authenticated_stun_only_and_ready(monkeypatch):
    def fail(self, **kwargs):
        raise AssertionError("disabled TURN contacted its configured provider")

    monkeypatch.setattr(CloudflareTurnHttpTransport, "generate", fail)
    app = create_app(_cloudflare_config(turn_disabled=True))
    with TestClient(app) as client:
        status = client.get("/status")
        assert status.status_code == 200
        assert status.json()["turnMode"] == "direct"
        assert client.get("/readyz").status_code == 204

        public_raw = _identity()
        denied = client.post("/v2/turn", json={
            "grant": {},
            "publicKeyHex": public_raw.hex(),
        })
        assert denied.status_code == 401

        grant = _admit(client, public_raw)
        response = client.post("/v2/turn", json={
            "grant": grant,
            "publicKeyHex": public_raw.hex(),
        })
        assert response.status_code == 200
        payload = response.json()
        assert payload["mode"] == "direct"
        assert payload["relayAvailable"] is False
        assert payload["iceServers"] == [{"urls": [
            "stun:stun.cloudflare.com:3478",
            "stun:stun.l.google.com:19302",
        ]}]
        assert payload["expiresAt"] > int(time.time())
        counters = app.state.metrics.snapshot()["counters"]
        assert counters["direct_ice_configurations_issued"] == 1
        assert counters.get("turn_credentials_issued", 0) == 0


def test_readiness_requirement_does_not_mistake_direct_mode_for_turn():
    with TestClient(create_app(Config(
        turn_disabled=True,
        readiness_require_turn=True,
    ))) as client:
        assert client.get("/readyz").status_code == 503
        assert "turn-unavailable" in client.get("/status").json()["readinessReasons"]


def _admit_v3(client, app, public_raw):
    manifest = client.get("/v3/manifest")
    assert manifest.status_code == 200
    response = client.post("/v3/admission", json={
        "publicKeyHex": public_raw.hex(),
        "nonce": "0123456789abcdef",
        "protocol": PROTOCOL_VERSIONS["SESSION_V3"],
        "capabilities": ["opaque-rendezvous"],
        "manifestHash": app.state.trust.manifest_hash(manifest.json()),
    })
    assert response.status_code == 200, response.text
    return response.json()["grant"]


def test_v3_manifest_advertises_turn_on_its_own_origin():
    app = create_app(Config(public_base_url="https://discovery.example/"))
    with TestClient(app) as client:
        endpoints = client.get("/v3/manifest").json()["payload"]["endpoints"]
    assert endpoints["turnV3"] == "https://discovery.example/v3/turn"


def test_v3_turn_route_awaits_managed_provider_and_returns_filtered_credentials(monkeypatch):
    monkeypatch.setattr(
        CloudflareTurnHttpTransport,
        "generate",
        lambda self, **kwargs: _response(),
    )
    app = create_app(_cloudflare_config())
    with TestClient(app) as client:
        public_raw = _identity()
        grant = _admit_v3(client, app, public_raw)
        response = client.post("/v3/turn", json={
            "grant": grant,
            "publicKeyHex": public_raw.hex(),
        })
    assert response.status_code == 200
    assert response.json()["iceServers"][0]["urls"] == [
        "turn:turn.cloudflare.com:3478?transport=udp",
        "turn:turn.cloudflare.com:3478?transport=tcp",
        "turn:turn.cloudflare.com:80?transport=tcp",
        "turns:turn.cloudflare.com:5349?transport=tcp",
        "turns:turn.cloudflare.com:443?transport=tcp",
    ]
    counters = app.state.metrics.snapshot()["counters"]
    assert counters["v3_turn_credentials_issued"] == 1
    assert counters.get("turn_credentials_issued", 0) == 0


def test_v3_turn_route_takes_only_a_v3_grant_for_the_same_key():
    servers = [{"urls": "turns:turn.example:5349", "username": "u", "credential": "c"}]
    app = create_app(Config(turn_servers_json=json.dumps(servers)))
    with TestClient(app) as client:
        public_raw = _identity()
        other_raw = _identity()
        v2_grant = _admit(client, public_raw)
        v3_grant = _admit_v3(client, app, public_raw)
        assert client.post("/v3/turn", json={"grant": v2_grant, "publicKeyHex": public_raw.hex()}).status_code == 401
        assert client.post("/v2/turn", json={"grant": v3_grant, "publicKeyHex": public_raw.hex()}).status_code == 401
        assert client.post("/v3/turn", json={"grant": v3_grant, "publicKeyHex": other_raw.hex()}).status_code == 401
        assert client.post("/v3/turn", json={"grant": [], "publicKeyHex": public_raw.hex()}).status_code == 401
        assert client.post("/v3/turn", json={
            "grant": v3_grant, "publicKeyHex": public_raw.hex(), "extra": True,
        }).status_code == 400
        response = client.post("/v3/turn", json={"grant": v3_grant, "publicKeyHex": public_raw.hex()})
    assert response.status_code == 200
    assert response.json()["iceServers"] == servers


def test_v3_turn_route_maps_all_upstream_failures_to_generic_retryable_503(monkeypatch):
    def fail(self, **kwargs):
        raise OSError(f"provider leaked {API_TOKEN}")

    monkeypatch.setattr(CloudflareTurnHttpTransport, "generate", fail)
    app = create_app(_cloudflare_config())
    with TestClient(app) as client:
        public_raw = _identity()
        grant = _admit_v3(client, app, public_raw)
        response = client.post("/v3/turn", json={
            "grant": grant,
            "publicKeyHex": public_raw.hex(),
        })
    assert response.status_code == 503
    assert response.json() == {"detail": "TURN is unavailable"}
    assert response.headers["retry-after"] == "1"
    assert API_TOKEN not in response.text


def test_v3_explicit_direct_mode_is_authenticated_stun_only(monkeypatch):
    def fail(self, **kwargs):
        raise AssertionError("disabled TURN contacted its configured provider")

    monkeypatch.setattr(CloudflareTurnHttpTransport, "generate", fail)
    app = create_app(_cloudflare_config(turn_disabled=True))
    with TestClient(app) as client:
        public_raw = _identity()
        assert client.post("/v3/turn", json={"grant": {}, "publicKeyHex": public_raw.hex()}).status_code == 401
        grant = _admit_v3(client, app, public_raw)
        response = client.post("/v3/turn", json={
            "grant": grant,
            "publicKeyHex": public_raw.hex(),
        })
    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "direct"
    assert payload["relayAvailable"] is False
    assert payload["iceServers"] == [{"urls": [
        "stun:stun.cloudflare.com:3478",
        "stun:stun.l.google.com:19302",
    ]}]
    counters = app.state.metrics.snapshot()["counters"]
    assert counters["v3_direct_ice_configurations_issued"] == 1
    assert counters.get("v3_turn_credentials_issued", 0) == 0


def test_v2_and_v3_turn_share_one_per_address_budget():
    app = create_app(Config(turn_disabled=True, turn_rate_burst=2, turn_rate_per_second=0.001))
    with TestClient(app) as client:
        public_raw = _identity()
        v2_grant = _admit(client, public_raw)
        v3_grant = _admit_v3(client, app, public_raw)
        assert client.post("/v2/turn", json={"grant": v2_grant, "publicKeyHex": public_raw.hex()}).status_code == 200
        assert client.post("/v3/turn", json={"grant": v3_grant, "publicKeyHex": public_raw.hex()}).status_code == 200
        limited = client.post("/v3/turn", json={"grant": v3_grant, "publicKeyHex": public_raw.hex()})
        assert limited.status_code == 429
        assert limited.headers["retry-after"] == "1"
        assert client.post("/v2/turn", json={"grant": v2_grant, "publicKeyHex": public_raw.hex()}).status_code == 429
    assert app.state.metrics.snapshot()["counters"]["v3_turn_rate_rejections"] == 1


def test_v3_turn_is_dark_while_v3_is_not_advertised():
    with TestClient(create_app(Config(advertise_v3=False, turn_disabled=True))) as client:
        public_raw = _identity()
        assert client.post("/v3/turn", json={"grant": {}, "publicKeyHex": public_raw.hex()}).status_code == 404
        grant = _admit(client, public_raw)
        assert client.post("/v2/turn", json={"grant": grant, "publicKeyHex": public_raw.hex()}).status_code == 200
