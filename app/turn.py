# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Short-lived TURN credentials bound to an admitted client identity."""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import hmac
import http.client
import json
import secrets
import ssl
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Protocol

from .config import Config
from .metrics import Metrics
from .strict_json import StrictJsonError, loads_strict
from .http_deadline import abort_connection as _abort_https_connection


CLOUDFLARE_TURN_HOST = "rtc.live.cloudflare.com"
CLOUDFLARE_TURN_RESPONSE_BYTES = 32 * 1024
CLOUDFLARE_TURN_MAX_CONCURRENCY = 8
CLOUDFLARE_TURN_QUEUE_TIMEOUT_SECONDS = 0.25
CLOUDFLARE_TURN_CACHE_ENTRIES = 4096
CLOUDFLARE_TURN_REFRESH_MARGIN_SECONDS = 90

_CLOUDFLARE_STUN_URLS = frozenset({
    "stun:stun.cloudflare.com:3478",
    "stun:stun.cloudflare.com:53",
    "stun:stun.cloudflare.com:443",
})
_CLOUDFLARE_FILTERED_TURN_URLS = frozenset({
    "turn:turn.cloudflare.com:53?transport=udp",
})
_CLOUDFLARE_ALLOWED_TURN_URLS = frozenset({
    "turn:turn.cloudflare.com:3478?transport=udp",
    "turn:turn.cloudflare.com:443?transport=udp",
    "turn:turn.cloudflare.com:3478?transport=tcp",
    "turn:turn.cloudflare.com:80?transport=tcp",
    "turns:turn.cloudflare.com:5349?transport=tcp",
    "turns:turn.cloudflare.com:443?transport=tcp",
})
_DIRECT_STUN_SERVERS = (
    {"urls": [
        "stun:stun.cloudflare.com:3478",
        "stun:stun.l.google.com:19302",
    ]},
)


class TurnUnavailableError(ValueError):
    """Raised when the selected TURN provider cannot safely issue credentials."""


class TurnProvider(Protocol):
    async def issue(self, public_key_hex: str, now: int | None = None) -> dict:
        """Issue credentials for one already-admitted public identity."""

    async def close(self) -> None:
        """Drain bounded in-flight provider work during application shutdown."""


@dataclass(frozen=True)
class CloudflareTurnHttpResponse:
    status: int
    content_type: str
    body: bytes


class CloudflareTurnTransport(Protocol):
    def generate(
        self,
        *,
        key_id: str,
        api_token: str,
        ttl_seconds: int,
        timeout_seconds: float,
    ) -> CloudflareTurnHttpResponse:
        """Perform the fixed Cloudflare credential-generation request."""


class CloudflareTurnHttpTransport:
    """Direct HTTPS transport for the managed TURN endpoint."""

    def __init__(
        self,
        connection_factory: Callable[..., http.client.HTTPSConnection] | None = None,
        ssl_context_factory: Callable[[], ssl.SSLContext] = ssl.create_default_context,
    ) -> None:
        self._connection_factory = connection_factory or http.client.HTTPSConnection
        self._ssl_context_factory = ssl_context_factory

    def generate(
        self,
        *,
        key_id: str,
        api_token: str,
        ttl_seconds: int,
        timeout_seconds: float,
    ) -> CloudflareTurnHttpResponse:
        path = f"/v1/turn/keys/{key_id}/credentials/generate-ice-servers"
        body = json.dumps({"ttl": ttl_seconds}, separators=(",", ":")).encode("ascii")
        connection = None
        abort_timer = None
        deadline = time.monotonic() + timeout_seconds
        try:
            context = self._ssl_context_factory()
            if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
                raise TurnUnavailableError("Cloudflare TURN TLS verification is unavailable")
            connection = self._connection_factory(
                CLOUDFLARE_TURN_HOST,
                port=443,
                timeout=timeout_seconds,
                context=context,
            )
            abort_timer = threading.Timer(
                timeout_seconds,
                _abort_https_connection,
                args=(connection,),
            )
            abort_timer.daemon = True
            abort_timer.start()
            connection.auto_open = 0
            connection.connect()
            if time.monotonic() >= deadline:
                raise TurnUnavailableError("Cloudflare TURN request timed out")
            connection.request(
                "POST",
                path,
                body=body,
                headers={
                    "Authorization": f"Bearer {api_token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            connection_socket = getattr(connection, "sock", None)
            if connection_socket is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TurnUnavailableError("Cloudflare TURN request timed out")
                connection_socket.settimeout(remaining)
            response = connection.getresponse()
            if response.status != 201:
                return CloudflareTurnHttpResponse(
                    status=response.status,
                    content_type=response.getheader("Content-Type", ""),
                    body=b"",
                )
            if response.getheader("Content-Encoding") not in (None, "identity"):
                raise TurnUnavailableError("Cloudflare TURN response is invalid")
            content_length = response.getheader("Content-Length")
            if content_length is not None:
                try:
                    declared_length = int(content_length)
                except (TypeError, ValueError):
                    raise TurnUnavailableError("Cloudflare TURN response is invalid") from None
                if not 0 <= declared_length <= CLOUDFLARE_TURN_RESPONSE_BYTES:
                    raise TurnUnavailableError("Cloudflare TURN response is invalid")
            chunks: list[bytes] = []
            received = 0
            while received <= CLOUDFLARE_TURN_RESPONSE_BYTES:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TurnUnavailableError("Cloudflare TURN request timed out")
                connection_socket = getattr(connection, "sock", None)
                if connection_socket is not None:
                    connection_socket.settimeout(remaining)
                chunk = response.read1(min(
                    4096,
                    CLOUDFLARE_TURN_RESPONSE_BYTES + 1 - received,
                ))
                if not chunk:
                    break
                chunks.append(chunk)
                received += len(chunk)
            response_body = b"".join(chunks)
            if len(response_body) > CLOUDFLARE_TURN_RESPONSE_BYTES:
                raise TurnUnavailableError("Cloudflare TURN response is invalid")
            return CloudflareTurnHttpResponse(
                status=response.status,
                content_type=response.getheader("Content-Type", ""),
                body=response_body,
            )
        except TurnUnavailableError:
            raise
        except (OSError, TimeoutError, http.client.HTTPException, ssl.SSLError):
            pass
        finally:
            if abort_timer is not None:
                abort_timer.cancel()
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass
        raise TurnUnavailableError("Cloudflare TURN request failed") from None


@dataclass(frozen=True)
class _CloudflareCacheEntry:
    payload: dict
    refresh_at_monotonic: float


class CloudflareTurnProvider:
    """Managed provider with identity-isolated caching and bounded outbound work."""

    def __init__(
        self,
        config: Config,
        transport: CloudflareTurnTransport | None = None,
        *,
        wall_clock: Callable[[], float] = time.time,
        monotonic_clock: Callable[[], float] = time.monotonic,
        metrics: Metrics | None = None,
    ) -> None:
        self._key_id = config.cloudflare_turn_key_id
        self._api_token = config.cloudflare_turn_api_token
        self._ttl_seconds = config.turn_ttl_seconds
        self._timeout_seconds = config.cloudflare_turn_timeout_seconds
        self._transport = transport or CloudflareTurnHttpTransport()
        self._wall_clock = wall_clock
        self._monotonic_clock = monotonic_clock
        self._metrics = metrics
        self._slots = asyncio.Semaphore(CLOUDFLARE_TURN_MAX_CONCURRENCY)
        self._lock = asyncio.Lock()
        self._cache: OrderedDict[str, _CloudflareCacheEntry] = OrderedDict()
        self._inflight: dict[str, asyncio.Task] = {}
        self._workers: set[asyncio.Task] = set()
        self._closed = False

    async def issue(self, public_key_hex: str, now: int | None = None) -> dict:
        cache_key = _identity_cache_key(public_key_hex)
        request_wall_time = int(self._wall_clock() if now is None else now)
        request_monotonic = self._monotonic_clock()
        async with self._lock:
            if self._closed:
                raise TurnUnavailableError("Cloudflare TURN provider is closed")
            self._prune_cache(request_monotonic)
            cached = self._cache.get(cache_key)
            if (
                cached is not None
                and cached.payload.get("expiresAt", 0)
                > request_wall_time + CLOUDFLARE_TURN_REFRESH_MARGIN_SECONDS
            ):
                self._cache.move_to_end(cache_key)
                self._metric_increment("cloudflare_turn_cache_hits")
                return copy.deepcopy(cached.payload)
            if cached is not None:
                self._cache.pop(cache_key, None)
            task = self._inflight.get(cache_key)
            if task is None:
                self._metric_increment("cloudflare_turn_cache_misses")
                task = asyncio.create_task(self._generate_and_cache(
                    cache_key,
                    request_wall_time=request_wall_time,
                    request_monotonic=request_monotonic,
                ))
                self._inflight[cache_key] = task
            else:
                self._metric_increment("cloudflare_turn_singleflight_joins")
        return copy.deepcopy(await asyncio.shield(task))

    async def close(self) -> None:
        async with self._lock:
            self._closed = True
            inflight = list(self._inflight.values())
        if inflight:
            await asyncio.gather(*inflight, return_exceptions=True)
        while self._workers:
            await asyncio.gather(*list(self._workers), return_exceptions=True)
        async with self._lock:
            self._cache.clear()
            self._inflight.clear()

    async def _generate_and_cache(
        self,
        cache_key: str,
        *,
        request_wall_time: int,
        request_monotonic: float,
    ) -> dict:
        current_task = asyncio.current_task()
        metric_started = self._monotonic_clock()
        try:
            response = await self._request_cloudflare()
            payload = _parse_cloudflare_response(
                response,
                expires_at=request_wall_time + self._ttl_seconds,
            )
            refresh_at = (
                request_monotonic
                + self._ttl_seconds
                - CLOUDFLARE_TURN_REFRESH_MARGIN_SECONDS
            )
            if refresh_at > request_monotonic:
                async with self._lock:
                    if not self._closed:
                        self._cache[cache_key] = _CloudflareCacheEntry(
                            payload=copy.deepcopy(payload),
                            refresh_at_monotonic=refresh_at,
                        )
                        self._cache.move_to_end(cache_key)
                        while len(self._cache) > CLOUDFLARE_TURN_CACHE_ENTRIES:
                            self._cache.popitem(last=False)
            self._metric_increment("cloudflare_turn_provider_successes")
            return payload
        except (TurnUnavailableError, TypeError, ValueError):
            self._metric_increment("cloudflare_turn_provider_failures")
            raise TurnUnavailableError("Cloudflare TURN is unavailable") from None
        finally:
            if self._metrics is not None:
                self._metrics.observe(
                    "cloudflare_turn_provider_latency_seconds",
                    max(0.0, self._monotonic_clock() - metric_started),
                )
            async with self._lock:
                if self._inflight.get(cache_key) is current_task:
                    self._inflight.pop(cache_key, None)

    async def _request_cloudflare(self) -> CloudflareTurnHttpResponse:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._timeout_seconds
        try:
            await asyncio.wait_for(
                self._slots.acquire(),
                timeout=max(0.001, min(
                    CLOUDFLARE_TURN_QUEUE_TIMEOUT_SECONDS,
                    deadline - loop.time(),
                )),
            )
        except asyncio.TimeoutError:
            self._metric_increment("cloudflare_turn_queue_rejections")
            raise TurnUnavailableError("Cloudflare TURN request timed out") from None

        remaining = deadline - loop.time()
        if remaining <= 0:
            self._slots.release()
            raise TurnUnavailableError("Cloudflare TURN request timed out")

        worker = asyncio.create_task(asyncio.to_thread(
            self._transport.generate,
            key_id=self._key_id,
            api_token=self._api_token,
            ttl_seconds=self._ttl_seconds,
            timeout_seconds=remaining,
        ))
        self._workers.add(worker)
        self._metric_increment("cloudflare_turn_provider_requests")
        try:
            response = await asyncio.wait_for(asyncio.shield(worker), timeout=remaining)
        except asyncio.TimeoutError:
            worker.add_done_callback(self._finish_detached_worker)
            self._metric_increment("cloudflare_turn_provider_timeouts")
            raise TurnUnavailableError("Cloudflare TURN request timed out") from None
        except asyncio.CancelledError:
            worker.add_done_callback(self._finish_detached_worker)
            raise
        except TurnUnavailableError:
            self._workers.discard(worker)
            self._slots.release()
            raise
        except Exception:
            self._workers.discard(worker)
            self._slots.release()
            raise TurnUnavailableError("Cloudflare TURN request failed") from None
        else:
            self._workers.discard(worker)
            self._slots.release()
            return response

    def _finish_detached_worker(self, worker: asyncio.Task) -> None:
        self._workers.discard(worker)
        self._slots.release()
        try:
            worker.result()
        except (asyncio.CancelledError, Exception):
            pass

    def _prune_cache(self, current_monotonic: float) -> None:
        stale = [
            key for key, entry in self._cache.items()
            if entry.refresh_at_monotonic <= current_monotonic
        ]
        for key in stale:
            self._cache.pop(key, None)

    def _metric_increment(self, name: str) -> None:
        if self._metrics is not None:
            self._metrics.increment(name)


class LegacyTurnProvider:
    """Existing local TURN REST and static ICE behavior, unchanged."""

    def __init__(self, config: Config, *, require_shared_secret: bool = False) -> None:
        self.config = config
        self.require_shared_secret = require_shared_secret

    async def issue(self, public_key_hex: str, now: int | None = None) -> dict:
        del public_key_hex
        current = int(time.time() if now is None else now)
        expires_at = current + self.config.turn_ttl_seconds
        secret_id, shared_secret, secret_expiry = _active_shared_secret(self.config, current)
        if shared_secret:
            if secret_expiry is not None:
                expires_at = min(expires_at, secret_expiry)
            urls = _turn_urls(self.config.turn_urls_json)
            prefix = _safe_prefix(self.config.turn_username_prefix)
            username = f"{expires_at}:{prefix}-{secret_id}-{secrets.token_hex(12)}"
            digest = hmac.new(
                shared_secret.encode("utf-8"),
                username.encode("utf-8"),
                hashlib.sha1,
            ).digest()
            credential = base64.b64encode(digest).decode("ascii")
            return {
                "iceServers": [{"urls": urls, "username": username, "credential": credential}],
                "expiresAt": expires_at,
            }

        if self.require_shared_secret:
            raise TurnUnavailableError("Configured coturn credentials are unavailable")
        try:
            servers = json.loads(self.config.turn_servers_json)
        except json.JSONDecodeError as exc:
            raise ValueError("static TURN configuration is invalid JSON") from exc
        if not valid_ice_servers(servers):
            raise ValueError("TURN is unavailable")
        return {"iceServers": servers, "expiresAt": expires_at}

    async def close(self) -> None:
        return None


class DirectStunProvider:
    """Explicit no-relay provider; never performs outbound provider work."""

    def __init__(self, config: Config) -> None:
        self._ttl_seconds = config.turn_ttl_seconds

    async def issue(self, public_key_hex: str, now: int | None = None) -> dict:
        # Admission already binds this request to the public identity. The key
        # is deliberately not retained because public STUN needs no credential.
        del public_key_hex
        current = int(time.time() if now is None else now)
        return {
            "iceServers": copy.deepcopy(list(_DIRECT_STUN_SERVERS)),
            "expiresAt": current + self._ttl_seconds,
            "relayAvailable": False,
            "mode": "direct",
        }

    async def close(self) -> None:
        return None


def effective_turn_provider(config: Config) -> str:
    """Resolve compatibility flags once for issuance, readiness and manifests."""
    selected = config.turn_provider
    if selected not in {"auto", "coturn", "cloudflare", "direct"}:
        raise ValueError("TURN provider must be auto, coturn, cloudflare, or direct")
    if config.turn_disabled:
        return "direct"
    if selected == "auto":
        return "cloudflare" if config.cloudflare_turn_key_id and config.cloudflare_turn_api_token else "coturn"
    return selected


class TurnCredentialIssuer:
    def __init__(
        self,
        config: Config,
        cloudflare_transport: CloudflareTurnTransport | None = None,
        metrics: Metrics | None = None,
    ) -> None:
        selection = effective_turn_provider(config)
        if selection == "direct":
            self.provider: TurnProvider = DirectStunProvider(config)
        else:
            cloudflare_configured = bool(
                config.cloudflare_turn_key_id and config.cloudflare_turn_api_token
            )
            if selection == "cloudflare" and not cloudflare_configured:
                raise ValueError("Cloudflare TURN requires its key ID and API token")
            if config.turn_provider == "coturn":
                _turn_urls(config.turn_urls_json)
                if not _active_shared_secret(config, int(time.time()))[1]:
                    raise ValueError("coturn requires an active shared-secret configuration")
            self.provider = (
                CloudflareTurnProvider(config, cloudflare_transport, metrics=metrics)
                if selection == "cloudflare"
                else LegacyTurnProvider(config, require_shared_secret=config.turn_provider == "coturn")
            )

    async def issue(self, public_key_hex: str, now: int | None = None) -> dict:
        return await self.provider.issue(public_key_hex, now)

    async def close(self) -> None:
        await self.provider.close()


def _parse_cloudflare_response(
    response: CloudflareTurnHttpResponse,
    *,
    expires_at: int,
) -> dict:
    if response.status != 201:
        raise TurnUnavailableError("Cloudflare TURN request was rejected")
    media_type = response.content_type.split(";", 1)[0].strip().lower()
    if media_type != "application/json":
        raise TurnUnavailableError("Cloudflare TURN response is invalid")
    try:
        decoded = loads_strict(
            response.body,
            max_bytes=CLOUDFLARE_TURN_RESPONSE_BYTES,
            max_depth=6,
            max_nodes=256,
            max_string_bytes=1024,
        )
    except StrictJsonError:
        raise TurnUnavailableError("Cloudflare TURN response is invalid") from None
    if not isinstance(decoded, dict) or set(decoded) != {"iceServers"}:
        raise TurnUnavailableError("Cloudflare TURN response is invalid")
    servers = decoded["iceServers"]
    if not isinstance(servers, list) or not 1 <= len(servers) <= 8:
        raise TurnUnavailableError("Cloudflare TURN response is invalid")

    authenticated_servers: list[dict] = []
    authenticated_url_count = 0
    seen_authenticated_urls: set[str] = set()
    for server in servers:
        if not isinstance(server, dict):
            raise TurnUnavailableError("Cloudflare TURN response is invalid")
        keys = set(server)
        if keys not in ({"urls"}, {"urls", "username", "credential"}):
            raise TurnUnavailableError("Cloudflare TURN response is invalid")
        urls = server.get("urls")
        if not isinstance(urls, list) or not 1 <= len(urls) <= 8:
            raise TurnUnavailableError("Cloudflare TURN response is invalid")
        if not all(isinstance(url, str) and len(url) <= 256 for url in urls):
            raise TurnUnavailableError("Cloudflare TURN response is invalid")
        if len(set(urls)) != len(urls):
            raise TurnUnavailableError("Cloudflare TURN response is invalid")
        if keys == {"urls"}:
            if any(url not in _CLOUDFLARE_STUN_URLS for url in urls):
                raise TurnUnavailableError("Cloudflare TURN response is invalid")
            continue

        username = server["username"]
        credential = server["credential"]
        if not _valid_cloudflare_credential(username) or not _valid_cloudflare_credential(credential):
            raise TurnUnavailableError("Cloudflare TURN response is invalid")
        filtered_urls: list[str] = []
        for url in urls:
            if url in _CLOUDFLARE_FILTERED_TURN_URLS:
                continue
            if url not in _CLOUDFLARE_ALLOWED_TURN_URLS:
                raise TurnUnavailableError("Cloudflare TURN response is invalid")
            filtered_urls.append(url)
        if filtered_urls:
            if not {
                "turn:turn.cloudflare.com:3478?transport=udp",
                "turns:turn.cloudflare.com:443?transport=tcp",
            }.issubset(filtered_urls):
                raise TurnUnavailableError("Cloudflare TURN response is invalid")
            if any(url in seen_authenticated_urls for url in filtered_urls):
                raise TurnUnavailableError("Cloudflare TURN response is invalid")
            seen_authenticated_urls.update(filtered_urls)
            authenticated_url_count += len(filtered_urls)
            if authenticated_url_count > 8:
                raise TurnUnavailableError("Cloudflare TURN response is invalid")
            authenticated_servers.append({
                "urls": filtered_urls,
                "username": username,
                "credential": credential,
            })
    if not valid_ice_servers(authenticated_servers):
        raise TurnUnavailableError("Cloudflare TURN response is invalid")
    return {"iceServers": authenticated_servers, "expiresAt": expires_at}


def _valid_cloudflare_credential(value) -> bool:
    return bool(
        isinstance(value, str)
        and 1 <= len(value.encode("utf-8")) <= 512
        and all(0x21 <= ord(character) <= 0x7E for character in value)
    )


def _identity_cache_key(public_key_hex: str) -> str:
    if not isinstance(public_key_hex, str):
        raise TurnUnavailableError("TURN identity is invalid")
    try:
        public_key = bytes.fromhex(public_key_hex)
    except ValueError as exc:
        raise TurnUnavailableError("TURN identity is invalid") from exc
    if len(public_key) != 65 or public_key[0] != 0x04:
        raise TurnUnavailableError("TURN identity is invalid")
    return hashlib.sha256(public_key).hexdigest()


def _active_shared_secret(config: Config, now: int) -> tuple[str, str, int | None]:
    strict = config.turn_provider == "coturn"
    minimum_bytes = 32 if strict else 16
    try:
        entries = json.loads(config.turn_shared_secrets_json)
    except json.JSONDecodeError as exc:
        raise ValueError("PARTICLE_TURN_SHARED_SECRETS_JSON is invalid JSON") from exc
    if not isinstance(entries, list) or len(entries) > 8:
        raise ValueError("PARTICLE_TURN_SHARED_SECRETS_JSON must contain at most eight entries")
    active: list[tuple[int, str, str, int]] = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"id", "secret", "activatesAt", "expiresAt"}:
            raise ValueError("TURN shared-secret entries have invalid fields")
        key_id = entry["id"]
        secret = entry["secret"]
        activates_at = entry["activatesAt"]
        expires_at = entry["expiresAt"]
        if (
            not isinstance(key_id, str) or not 1 <= len(key_id) <= 16
            or not all(character.isalnum() or character in "-_" for character in key_id)
            or not isinstance(secret, str) or len(secret.encode("utf-8")) < minimum_bytes
            or (strict and (any(character.isspace() for character in secret) or secret.lower().startswith(("replace", "changeme", "example"))))
            or not isinstance(activates_at, int) or isinstance(activates_at, bool)
            or not isinstance(expires_at, int) or isinstance(expires_at, bool)
            or expires_at <= activates_at
        ):
            raise ValueError("TURN shared-secret entry is invalid")
        if activates_at <= now < expires_at:
            active.append((activates_at, key_id, secret, expires_at))
    if active:
        _, key_id, secret, expires_at = max(active)
        return key_id, secret, expires_at
    if strict and entries:
        return "", "", None
    if config.turn_shared_secret:
        secret = config.turn_shared_secret
        if strict and (len(secret.encode("utf-8")) < minimum_bytes or any(character.isspace() for character in secret) or secret.lower().startswith(("replace", "changeme", "example"))):
            raise ValueError("coturn requires a non-example shared secret of at least 32 bytes")
        return "legacy", secret, None
    return "", "", None


def _turn_urls(raw: str) -> list[str]:
    try:
        urls = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("PARTICLE_TURN_URLS_JSON is invalid JSON") from exc
    if not isinstance(urls, list) or not 1 <= len(urls) <= 16:
        raise ValueError("PARTICLE_TURN_URLS_JSON must contain 1 to 16 URLs")
    if not all(isinstance(url, str) and url.startswith(("turn:", "turns:")) for url in urls):
        raise ValueError("TURN URLs must use turn: or turns:")
    return urls


def _safe_prefix(value: str) -> str:
    if not value or len(value) > 32 or not all(ch.isalnum() or ch in "-_" for ch in value):
        raise ValueError("PARTICLE_TURN_USERNAME_PREFIX is invalid")
    return value


def valid_ice_servers(value) -> bool:
    if not isinstance(value, list) or not 1 <= len(value) <= 16:
        return False
    for server in value:
        if not isinstance(server, dict) or set(server) != {"urls", "username", "credential"}:
            return False
        urls = server.get("urls")
        entries = urls if isinstance(urls, list) else [urls]
        if not entries or not all(isinstance(url, str) and url.startswith(("turn:", "turns:")) for url in entries):
            return False
        if not isinstance(server.get("username"), str) or not isinstance(server.get("credential"), str):
            return False
    return True
