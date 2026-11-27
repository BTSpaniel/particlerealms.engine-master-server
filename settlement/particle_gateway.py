# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bounded HTTP access to explicitly pinned first-party consensus validators."""
from __future__ import annotations

import asyncio
import concurrent.futures
import http.client
import ipaddress
import json
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

from .contracts import MAX_RECOVERY_BYTES, SettlementError, canonical_request, digest_id, identifier, require
from .particle_finality import (header_hash, validate_trust, verify_certificate,
                                verify_currency_response)
from .quorum_executor import FINANCIAL_ACTIONS
from .quorum_wire import MAX_PACKET_BYTES, canonical_packet, parse_packet

PROTOCOL = "particle-bft-v1"
RPC_PATH = "/v3/consensus"
RPC_TIMEOUT = 3.0


def endpoint(value):
    require(type(value) is str and len(value) <= 2048, "particle-rpc-endpoint-invalid")
    parsed = urlsplit(value)
    try:
        port = parsed.port
    except ValueError as error:
        raise SettlementError("particle-rpc-endpoint-invalid") from error
    require(parsed.hostname and not parsed.username and not parsed.password and not parsed.query
            and not parsed.fragment and parsed.path in ("", "/", RPC_PATH)
            and (parsed.scheme == "https" or parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1"))
            and (port is None or 1 <= port <= 65535), "particle-rpc-endpoint-invalid")
    return parsed


class ParticleHTTP:
    """At most four live blocking requests, including abandoned caller requests.

    The absolute timer interrupts connected sockets. DNS/connect work that has
    not returned still owns its worker and capacity slot; cancellation cannot
    create an unbounded series of detached resolver threads.
    """
    def __init__(self, *, timeout=RPC_TIMEOUT, workers=4, connection_factory=None):
        require(type(workers) is int and 1 <= workers <= 4 and 0 < timeout <= 10, "particle-rpc-limits-invalid")
        self.timeout, self.workers = timeout, workers
        self.factory = connection_factory
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="particle-rpc")
        self.pending = set()
        self.slots = asyncio.Semaphore(workers)
        self.closed = False
        self.addresses = {}
        self.address_lock = threading.Lock()

    def _resolve(self, host, port, deadline):
        try:
            literal = ipaddress.ip_address(host)
            return [(socket.AF_INET if literal.version == 4 else socket.AF_INET6, str(literal))]
        except ValueError:
            pass
        with self.address_lock:
            cached = self.addresses.get((host, port))
            if cached and cached[0] > time.monotonic():
                return cached[1]
        remaining = min(2.0, deadline - time.monotonic())
        require(remaining > 0, "particle-rpc-timeout", 503)
        # libc's DNS call cannot be cancelled as a thread. This isolated child
        # prints at most eight numeric addresses and has one owned lifetime.
        program = ("import json,socket,sys; "
            "a=socket.getaddrinfo(sys.argv[1],int(sys.argv[2]),type=socket.SOCK_STREAM); "
            "print(json.dumps([(f,s[0]) for f,_,_,_,s in a if f in (socket.AF_INET,socket.AF_INET6)][:8]))")
        try:
            completed = subprocess.run([sys.executable, "-I", "-B", "-c", program, host, str(port)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=remaining, check=False, **({"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}))
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SettlementError("particle-rpc-resolution-timeout", 503) from error
        require(completed.returncode == 0 and 0 < len(completed.stdout) <= 4096,
                "particle-rpc-resolution-invalid", 503)
        try:
            decoded = json.loads(completed.stdout)
            require(type(decoded) is list and 1 <= len(decoded) <= 8, "particle-rpc-resolution-invalid", 503)
            addresses = []
            for row in decoded:
                require(type(row) is list and len(row) == 2 and type(row[0]) is int and type(row[1]) is str,
                        "particle-rpc-resolution-invalid", 503)
                ip = ipaddress.ip_address(row[1])
                require(row[0] == (socket.AF_INET if ip.version == 4 else socket.AF_INET6), "particle-rpc-resolution-invalid", 503)
                addresses.append((row[0], str(ip)))
        except (ValueError, UnicodeError) as error:
            raise SettlementError("particle-rpc-resolution-invalid", 503) from error
        with self.address_lock:
            if len(self.addresses) >= 8:
                self.addresses.pop(next(iter(self.addresses)))
            self.addresses[(host, port)] = (time.monotonic() + 60, addresses)
        return addresses

    def _call(self, url, packet):
        parsed = endpoint(url)
        raw = canonical_packet(packet).encode()
        cls = self.factory or (http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection)
        connection = cls(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), timeout=self.timeout)
        connection.auto_open = 0
        deadline, expired, active = time.monotonic() + self.timeout, threading.Event(), [None]
        response = None

        def abort():
            expired.set()
            sock = connection.sock or active[0]
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sock.close()

        def check():
            require(not expired.is_set() and time.monotonic() < deadline, "particle-rpc-timeout", 503)

        timer = threading.Timer(self.timeout, abort)
        timer.daemon = True
        timer.start()
        try:
            if self.factory is None:
                # HTTPSConnection still owns TLS hostname/SNI verification;
                # only its TCP connector changes to the bounded numeric path.
                def connect_numeric(address, _timeout, source_address=None):
                    host, port = address
                    addresses = self._resolve(host, port, deadline)
                    last = None
                    for family, ip in addresses:
                        check()
                        sock = socket.socket(family, socket.SOCK_STREAM)
                        active[0] = sock
                        try:
                            sock.settimeout(max(0.001, deadline - time.monotonic()))
                            if source_address is not None:
                                sock.bind(source_address)
                            sock.connect((ip, port) if family == socket.AF_INET else (ip, port, 0, 0))
                            check()
                            return sock
                        except OSError as error:
                            last = error
                            sock.close()
                            active[0] = None
                    raise last or OSError("No approved address resolved")
                connection._create_connection = connect_numeric
            if self.factory is None and parsed.scheme == "https":
                # Expose the SSL socket to the absolute timer before handshake;
                # closing the pre-wrap socket cannot interrupt SSL after its
                # file descriptor has been transferred to the wrapper.
                http.client.HTTPConnection.connect(connection)
                check()
                connection.sock = connection._context.wrap_socket(connection.sock,
                    server_hostname=connection.host, do_handshake_on_connect=False)
                active[0] = connection.sock
                connection.sock.settimeout(max(0.001, deadline - time.monotonic()))
                connection.sock.do_handshake()
            else:
                connection.connect()
            active[0] = connection.sock
            check()
            connection.request("POST", RPC_PATH, raw, {"Content-Type": "application/json", "Accept": "application/json"})
            response = connection.getresponse()
            check()
            data = bytearray()
            while True:
                check()
                chunk = response.read1(min(65536, MAX_PACKET_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                require(len(data) <= MAX_PACKET_BYTES, "particle-rpc-response-too-large", 503)
            check()
            value = parse_packet(bytes(data))
            require(response.status == 200 and type(value) is dict and set(value) == {"result"}
                    and type(value["result"]) is dict, "particle-rpc-unavailable", 503)
            return value["result"]
        except SettlementError:
            raise
        except (OSError, TimeoutError, ValueError, http.client.HTTPException) as error:
            raise SettlementError("particle-rpc-timeout" if expired.is_set() else "particle-rpc-unavailable", 503) from error
        finally:
            timer.cancel()
            if response is not None:
                response.close()
            connection.close()
            if active[0] is not None:
                active[0].close()
            timer.join(timeout=0.1)

    async def call(self, url, packet):
        require(not self.closed, "particle-rpc-closed", 503)
        endpoint(url)
        canonical_packet(packet)
        try:
            await asyncio.wait_for(self.slots.acquire(), 0.1)
        except TimeoutError as error:
            raise SettlementError("particle-rpc-busy", 503) from error
        loop = asyncio.get_running_loop()
        if self.closed:
            self.slots.release()
            raise SettlementError("particle-rpc-closed", 503)
        try:
            future = self.pool.submit(self._call, url, packet)
        except BaseException:
            self.slots.release()
            raise
        self.pending.add(future)

        def done(completed):
            def release():
                self.pending.discard(completed)
                self.slots.release()
            try:
                loop.call_soon_threadsafe(release)
            except RuntimeError:
                pass
        future.add_done_callback(done)
        try:
            return await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(future)), self.timeout + 0.5)
        except TimeoutError as error:
            raise SettlementError("particle-rpc-timeout", 503) from error

    async def close(self):
        self.closed = True
        # Already-running calls retain their slots until their absolute socket
        # timeout completes; no new work is admitted or queued by shutdown.
        pending = tuple(self.pending)
        if pending:
            await asyncio.gather(*(asyncio.wrap_future(value) for value in pending), return_exceptions=True)
        self.pool.shutdown(wait=False, cancel_futures=True)


class ParticleGateway:
    settlement_mode = "quorum"

    def __init__(self, endpoints, trust, ledger_id, network_id, *, clock=None, transport=None):
        require(type(endpoints) in (list, tuple) and 1 <= len(endpoints) <= 4
                and len(set(endpoints)) == len(endpoints), "particle-gateway-endpoints-invalid")
        for value in endpoints:
            endpoint(value)
        self.endpoints = tuple(endpoints)
        self.trust = parse_packet(canonical_packet(validate_trust(trust)))
        self.ledger_id, self.network_id = digest_id(ledger_id), identifier(network_id)
        require(self.ledger_id == self.trust["genesis"]["ledgerId"], "particle-gateway-ledger-mismatch")
        self.clock = clock or (lambda: time.time_ns() // 1000000)
        self.transport = transport or ParticleHTTP()
        self.owns_transport = transport is None
        self.limit = asyncio.Semaphore(4)
        self.initialized, self.closed = False, False
        self.init_lock = asyncio.Lock()

    async def _all(self, method, params):
        packet = {"method": method, "params": params}
        values = await asyncio.gather(*(self.transport.call(url, packet) for url in self.endpoints), return_exceptions=True)
        result = [(url, value) for url, value in zip(self.endpoints, values) if isinstance(value, dict)]
        require(result, "particle-rpc-unavailable", 503)
        return result

    async def initialize(self):
        async with self.init_lock:
            require(not self.closed, "particle-gateway-closed", 503)
            if self.initialized:
                return
            statuses = await self._all("status", {})
            self.available = tuple(url for url, value in statuses if value.get("protocol") == PROTOCOL
                and value.get("genesisHash") == self.trust["genesisHash"] and value.get("ledgerId") == self.ledger_id
                and value.get("genesis") == self.trust["genesis"])
            require(self.available, "particle-node-identity-mismatch", 503)
            self.initialized = True

    async def _responsive_endpoints(self):
        statuses = await self._all("status", {})
        return tuple(url for url, value in statuses if value.get("protocol") == PROTOCOL
            and value.get("genesisHash") == self.trust["genesisHash"] and value.get("ledgerId") == self.ledger_id
            and value.get("genesis") == self.trust["genesis"] and value.get("ready") is True)

    def status(self):
        return {"enabled": True, "settlementMode": "quorum", "protocol": PROTOCOL, "ledgerId": self.ledger_id,
                "networkId": self.network_id, "chainId": self.trust["chainId"], "ready": self.initialized and not self.closed,
                "actions": sorted(FINANCIAL_ACTIONS), "settlementProfile": "financial-only-v1", "requestVersions": [2],
                "computeEnabled": False, "resourcesEnabled": False, "issuanceEnabled": False, "bridgesEnabled": False}

    def public_supply_report(self, epoch=None, version=1):
        raise SettlementError("quorum-public-report-requires-finalized-query", 503)

    async def _hint(self, height, digest):
        trust = dict(self.trust)
        if height is None:
            return trust
        require(type(height) in (str, int) and str(height).isdigit(), "particle-trust-height-invalid")
        height, digest = int(height), digest_id(digest)
        require(self.trust["trustedHeight"] <= height < 2**53, "particle-trust-rollback", 409)
        if height == 0:
            require(digest == self.trust["genesisHash"], "particle-trust-pin-mismatch", 409)
            return trust
        for _, value in await self._all("checkpoint", {"height": height}):
            if not value.get("available"):
                continue
            try:
                header, certificate = value.get("header"), value.get("certificate")
                verify_certificate(header, certificate, trust["genesis"])
                require(header["height"] == height and header_hash(header) == digest, "particle-trust-pin-mismatch", 409)
                return {**trust, "trustedHeight": height, "trustedHash": digest, "trustedAt": header["timeMs"]}
            except (SettlementError, KeyError, TypeError, ValueError):
                continue
        raise SettlementError("particle-trust-checkpoint-unavailable", 503)

    async def handle(self, envelope, expected_action=None, trusted_height=None, trusted_hash=None):
        raw = canonical_request(envelope).encode()
        require(0 < len(raw) <= MAX_RECOVERY_BYTES and type(envelope) is dict and type(envelope.get("body")) is dict,
                "quorum-request-invalid")
        body = envelope["body"]
        require(body.get("format") == "particle-currency-request-v2" and body.get("ledgerId") == self.ledger_id
                and body.get("networkId") == self.network_id and body.get("action") in FINANCIAL_ACTIONS
                and (expected_action is None or body.get("action") == expected_action), "quorum-request-binding-invalid")
        require((trusted_height is None) == (trusted_hash is None), "quorum-trust-hint-incomplete")
        try:
            await asyncio.wait_for(self.limit.acquire(), 0.1)
        except TimeoutError as error:
            raise SettlementError("quorum-gateway-busy", 503) from error
        try:
            async with asyncio.timeout(20):
                await self.initialize()
                validate_trust(self.trust, self.clock())
                trust = await self._hint(trusted_height, trusted_hash)
                validate_trust(trust, self.clock())
                attempted = set()
                while True:
                    values = await self._all("result", {"request": envelope, "minimumHeight": trust["trustedHeight"]})
                    for _, value in values:
                        if value.get("available"):
                            try:
                                response = value.get("response")
                                canonical_packet(response)
                                verify_currency_response(response, trust, envelope, self.ledger_id, self.clock())
                                return response
                            except (SettlementError, KeyError, TypeError, ValueError):
                                continue
                    if len(attempted) < len(self.endpoints):
                        # Check all configured replicas before transmitting the
                        # exact original request. An unproved pending/accepted
                        # reply cannot veto progress through honest replicas.
                        available = await self._responsive_endpoints()
                        responsive = {url for url, _ in values}
                        selected = next((url for url in available if url in responsive and url not in attempted), None)
                        if selected is not None:
                            # At most one attempt per explicit endpoint, with
                            # another all-replica outcome query before failover.
                            attempted.add(selected)
                            try:
                                await self.transport.call(selected, {"method": "submit", "params": {"request": envelope,
                                    "minimumHeight": trust["trustedHeight"]}})
                            except (SettlementError, OSError, TimeoutError):
                                pass
                    await asyncio.sleep(0.15)
        except TimeoutError as error:
            raise SettlementError("quorum-finality-pending", 503) from error
        finally:
            self.limit.release()

    async def close(self):
        self.closed, self.initialized = True, False
        if self.owns_transport:
            await self.transport.close()
