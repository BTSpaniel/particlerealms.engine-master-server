# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bounded HTTP-to-CometBFT gateway. Every wallet read also reaches consensus.

The gateway neither signs money nor mutates a replica. It waits for the next
committed header so transaction results have verifiable LastResultsHash proofs.
"""
import asyncio
import base64
import hashlib
import json
import time
import http.client
import socket
import threading
from urllib.parse import urlsplit

from starlette.concurrency import run_in_threadpool

from .cometbft import (FORMAT, MAX_POWER, _int, _millis, header_hash, merkle_hash,
                      result_bytes, verify_currency_response)
from .contracts import SettlementError, canonical_request, digest_id, require, MAX_RECOVERY_BYTES
from .quorum_abci import COMET_VERSION
from .quorum_executor import MAX_BLOCK_BYTES, MAX_BLOCK_TRANSACTIONS, FINANCIAL_ACTIONS
from .quorum_primitives import merkle_aunts
from .quorum_wire import canonical_packet, parse_packet

MAX_RPC_BYTES = 16 * 1024 * 1024
MAX_PROOF_BYTES = 2 * 1024 * 1024
RPC_TIMEOUT_SECONDS = 3


def b64(value):
    return base64.b64encode(value).decode()


class CometRPC:
    def __init__(self, url):
        parsed = urlsplit(url)
        require(parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1") and parsed.port
                and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment
                and parsed.path in ("", "/"), "quorum-rpc-loopback-required", 503)
        self.url, self.host, self.port = url, parsed.hostname, parsed.port

    def call(self, method, params=None, *, missing=False):
        payload = canonical_packet({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
        deadline = time.monotonic() + RPC_TIMEOUT_SECONDS
        connection = http.client.HTTPConnection(self.host, self.port, timeout=RPC_TIMEOUT_SECONDS)
        # Only this explicit connect may open a socket. A deadline abort must
        # never be followed by HTTPConnection silently reconnecting in request.
        connection.auto_open = 0
        active_socket = [None]
        response = None
        expired = threading.Event()
        def abort():
            expired.set()
            target = active_socket[0] or connection.sock
            if target is not None:
                try:
                    target.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                target.close()
        timer = threading.Timer(RPC_TIMEOUT_SECONDS, abort)
        timer.daemon = True
        timer.start()
        try:
            connection.connect()
            active_socket[0] = connection.sock
            # The timer may have fired while connect had not yet assigned sock.
            require(not expired.is_set() and time.monotonic() < deadline, "quorum-rpc-timeout", 503)
            connection.request("POST", "/", payload, {"Content-Type": "application/json"})
            response = connection.getresponse()
            require(not expired.is_set() and time.monotonic() < deadline, "quorum-rpc-timeout", 503)
            status = response.status
            raw = bytearray()
            while True:
                require(not expired.is_set() and time.monotonic() < deadline, "quorum-rpc-timeout", 503)
                chunk = response.read1(min(65536, MAX_RPC_BYTES + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
                require(len(raw) <= MAX_RPC_BYTES, "quorum-rpc-response-too-large", 503)
            require(not expired.is_set() and time.monotonic() < deadline, "quorum-rpc-timeout", 503)
            require(len(raw) <= MAX_RPC_BYTES, "quorum-rpc-response-too-large", 503)
            value = parse_packet(bytes(raw), maximum=MAX_RPC_BYTES)
        except SettlementError:
            raise
        except (http.client.HTTPException, TimeoutError, ValueError, OSError) as error:
            code = "quorum-rpc-timeout" if expired.is_set() or time.monotonic() >= deadline else "quorum-rpc-unavailable"
            raise SettlementError(code, 503) from error
        finally:
            timer.cancel()
            if response is not None:
                response.close()
            connection.close()
            if active_socket[0] is not None:
                active_socket[0].close()
            timer.join(timeout=0.1)
        require(type(value) is dict, "quorum-rpc-response-invalid", 503)
        if value.get("error"):
            detail = str(value["error"].get("data", ""))[:512] if type(value["error"]) is dict else ""
            if missing and "not found" in detail.lower():
                return None
            raise SettlementError("quorum-rpc-rejected", 503)
        require(status == 200, "quorum-rpc-http-status", 503)
        require(type(value.get("result")) is dict, "quorum-rpc-response-invalid", 503)
        return value["result"]


class QuorumGateway:
    settlement_mode = "quorum"
    def __init__(self, rpc_url, trust, ledger_id, network_id, *, clock=None):
        self.rpc = CometRPC(rpc_url)
        self.trust, self.ledger_id, self.network_id = trust, digest_id(ledger_id), network_id
        self.clock = clock or (lambda: time.time_ns() // 1000000)
        self.limit = asyncio.Semaphore(4)
        self.rpc_limit = asyncio.Semaphore(4)
        self.initialized = False
        self.init_lock = asyncio.Lock()

    async def _rpc(self, method, params=None, **options):
        async with self.rpc_limit:
            return await run_in_threadpool(self.rpc.call, method, params, **options)

    async def initialize(self):
        async with self.init_lock:
            if self.initialized:
                return
            status, genesis = await asyncio.gather(self._rpc("status"), self._rpc("genesis"))
            info = status.get("node_info", {})
            require(info.get("version") == COMET_VERSION and info.get("network") == self.trust["chainId"], "quorum-node-identity-mismatch", 503)
            document = genesis.get("genesis")
            require(type(document) is dict and document.get("chain_id") == self.trust["chainId"]
                    and "sha256:256:" + hashlib.sha256(canonical_packet(document).encode()).hexdigest() == self.trust["genesisHash"],
                    "quorum-consensus-genesis-mismatch", 503)
            anchor = await self._header(_int(self.trust["trustedHeight"], 1))
            require("sha256:256:" + header_hash(anchor["header"]).hex() == self.trust["trustedHash"]
                    and _millis(anchor["header"]["time"]) == self.trust["trustedAt"], "quorum-trust-pin-mismatch", 503)
            self.initialized = True

    def status(self):
        return {"enabled": True, "settlementMode": "quorum", "ledgerId": self.ledger_id,
                "networkId": self.network_id, "chainId": self.trust["chainId"], "cometVersion": COMET_VERSION,
                "ready": self.initialized, "actions": sorted(FINANCIAL_ACTIONS),
                "settlementProfile": "financial-only-v1", "requestVersions": [2],
                "computeEnabled": False, "resourcesEnabled": False,
                "issuanceEnabled": False, "bridgesEnabled": False}

    async def close(self):
        self.initialized = False

    def public_supply_report(self, epoch=None, version=1):
        raise SettlementError("quorum-public-report-requires-finalized-query", 503)

    async def _header(self, height):
        value = await self._rpc("commit", {"height": str(height)})
        signed = value.get("signed_header")
        require(type(signed) is dict and _int(signed.get("header", {}).get("height"), 1) == height, "quorum-rpc-header-invalid", 503)
        return signed

    async def _validators(self, height):
        rows = []
        for page in (1, 2):
            value = await self._rpc("validators", {"height": str(height), "page": str(page), "per_page": "100"})
            total = _int(value.get("total"), 1, 128)
            batch = value.get("validators")
            require(type(batch) is list and 0 < len(batch) <= 100 and _int(value.get("block_height"), 1) == height,
                    "quorum-rpc-validators-invalid", 503)
            rows.extend(batch)
            if len(rows) == total:
                return rows
            require(len(rows) < total, "quorum-rpc-validators-invalid", 503)
        raise SettlementError("quorum-rpc-validators-invalid", 503)

    async def _proof(self, located, raw, trust, deadline):
        height, index = _int(located.get("height"), 1), _int(located.get("index"))
        require(height >= trust["trustedHeight"], "quorum-outcome-query-required", 409)
        while True:
            require(time.monotonic() < deadline, "quorum-finality-pending", 503)
            status = await self._rpc("status")
            if _int(status.get("sync_info", {}).get("latest_block_height")) >= height + 1:
                break
            await asyncio.sleep(0.15)
        block, results = await asyncio.gather(self._rpc("block", {"height": str(height)}), self._rpc("block_results", {"height": str(height)}))
        encoded = block.get("block", {}).get("data", {}).get("txs") or []
        require(type(encoded) is list and 1 <= len(encoded) <= MAX_BLOCK_TRANSACTIONS and index < len(encoded), "quorum-rpc-block-invalid", 503)
        try:
            transactions = [base64.b64decode(value, validate=True) for value in encoded]
        except (ValueError, TypeError) as error:
            raise SettlementError("quorum-rpc-block-invalid", 503) from error
        require(sum(map(len, transactions)) <= MAX_BLOCK_BYTES and transactions[index] == raw, "quorum-rpc-transaction-mismatch", 503)
        rows = results.get("txs_results")
        require(type(rows) is list and len(rows) == len(transactions), "quorum-rpc-results-invalid", 503)
        executions = [{"code": row.get("code", 0), "data": row.get("data") or "", "gas_wanted": row.get("gas_wanted", "0"),
                       "gas_used": row.get("gas_used", "0")} for row in rows]
        execution = executions[index]
        require(_int(execution["code"]) == 0, "quorum-request-rejected", 400)
        serialized_results = [result_bytes(row) for row in executions]
        cache = {}

        async def light(target):
            require(time.monotonic() < deadline, "quorum-finality-pending", 503)
            if target not in cache:
                require(len(cache) < 66, "quorum-proof-path-too-long", 409)
                signed, current, following = await asyncio.gather(self._header(target), self._validators(target), self._validators(target + 1))
                cache[target] = {"signedHeader": signed, "validatorSet": current, "nextValidatorSet": following}
            return cache[target]

        async def path(start, end):
            if start == end:
                return []
            left, right = await light(start), await light(end)
            signatures = right["signedHeader"]["commit"]["signatures"]
            addresses = {item["validator_address"].upper() for item in signatures if item.get("block_id_flag") == 2}
            members = left["nextValidatorSet"]
            total = sum(_int(member["voting_power"], 1, MAX_POWER) for member in members)
            overlap = sum(_int(member["voting_power"], 1, MAX_POWER) for member in members if member["address"].upper() in addresses)
            if end == start + 1 or overlap * 3 > total:
                return [right]
            middle = (start + end) // 2
            return await path(start, middle) + await path(middle, end)

        start = await light(trust["trustedHeight"])
        steps = await path(trust["trustedHeight"], height)
        steps.append(await light(height + 1))
        require(len(steps) <= 64, "quorum-proof-path-too-long", 409)
        proof = {"format": FORMAT, "trusted": {"header": start["signedHeader"]["header"], "validatorSet": start["validatorSet"], "nextValidatorSet": start["nextValidatorSet"]},
                 "headers": steps, "transaction": {"height": height, "index": index, "total": len(transactions), "bytes": b64(raw),
                    "aunts": [b64(item) for item in merkle_aunts([hashlib.sha256(tx).digest() for tx in transactions], index)]},
                 "result": {"height": height, "index": index, "total": len(transactions), "execTxResult": execution,
                    "aunts": [b64(item) for item in merkle_aunts(serialized_results, index)]}}
        body = json.loads(base64.b64decode(execution["data"], validate=True))
        return {"body": body, "finality": proof}

    async def handle(self, envelope, expected_action=None, trusted_height=None, trusted_hash=None):
        raw = canonical_request(envelope).encode()
        require(0 < len(raw) <= MAX_RECOVERY_BYTES and type(envelope) is dict and type(envelope.get("body")) is dict,
                "quorum-request-invalid")
        body = envelope["body"]
        require(body.get("format") == "particle-currency-request-v2" and body.get("ledgerId") == self.ledger_id
                and body.get("networkId") == self.network_id and (expected_action is None or body.get("action") == expected_action), "quorum-request-binding-invalid")
        require((trusted_height is None) == (trusted_hash is None), "quorum-trust-hint-incomplete")
        try:
            await asyncio.wait_for(self.limit.acquire(), 0.1)
        except TimeoutError as error:
            raise SettlementError("quorum-gateway-busy", 503) from error
        try:
            await self.initialize()
            trust = dict(self.trust)
            if trusted_height is not None:
                trust["trustedHeight"], trust["trustedHash"] = _int(trusted_height, 1, 2**53 - 1), digest_id(trusted_hash)
                header = (await self._header(trust["trustedHeight"]))["header"]
                require("sha256:256:" + header_hash(header).hex() == trust["trustedHash"], "quorum-trust-pin-mismatch", 409)
                trust["trustedAt"] = _millis(header["time"])
            require(trust["trustedAt"] + trust["trustingPeriodMs"] > self.clock(), "quorum-trust-expired", 409)
            digest, deadline = hashlib.sha256(raw).hexdigest().upper(), time.monotonic() + 20
            located = await self._rpc("tx", {"hash": digest, "prove": False}, missing=True)
            if located is None:
                submission = await self._rpc("broadcast_tx_sync", {"tx": b64(raw)})
                require(_int(submission.get("code", 0)) == 0, "quorum-request-rejected", 400)
            while located is None:
                require(time.monotonic() < deadline, "quorum-finality-pending", 503)
                await asyncio.sleep(0.15)
                located = await self._rpc("tx", {"hash": digest, "prove": False}, missing=True)
            response = await self._proof(located, raw, trust, deadline)
            canonical_packet(response)
            await run_in_threadpool(verify_currency_response, response, trust, envelope, self.ledger_id, self.clock())
            return response
        finally:
            self.limit.release()
