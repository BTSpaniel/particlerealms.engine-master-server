# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Opt-in first-party validator actor on the master's existing HTTPS listener.

All database/core work belongs to one bounded worker. Peer requests are signed
against explicit genesis membership. No service fallback can write this ledger.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import logging
import re
import secrets
import time
from collections import OrderedDict

from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .contracts import MAX_RECOVERY_BYTES, SettlementError, canonical_request, exact, integer, require
from .particle_finality import (b64, build_proof, genesis_hash, header_hash, sign_message, unb64,
                                validate_genesis, verify_message)
from .particle_gateway import ParticleHTTP, PROTOCOL, RPC_PATH, endpoint
from .quorum_executor import FINANCIAL_ACTIONS, MAX_BLOCK_BYTES, MAX_BLOCK_TRANSACTIONS
from .quorum_wire import MAX_PACKET_BYTES, canonical_packet, parse_packet
from .storage_budget import RECOVERY_ACTIONS

MAX_MEMPOOL_BYTES = 4 * 1024 * 1024
MAX_MEMPOOL_ENTRIES = 128
MAX_OUTBOX_BYTES = 16 * 1024 * 1024
MAX_OUTBOX_ENTRIES = 128
TRANSPORT_FORMAT = "particle-bft-transport-v1"
logger = logging.getLogger(__name__)


class ParticleRuntime:
    def __init__(self, executor, genesis, private_key, peers, *, clock=None, monotonic=None,
                 transport=None, round_timeout=1.0, core_factory=None):
        validate_genesis(genesis)
        self.genesis = parse_packet(canonical_packet(genesis))
        self.genesis_hash = genesis_hash(genesis)
        self.executor, self.key = executor, private_key
        self.validator = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        require(self.validator in genesis["validators"], "particle-validator-not-approved", 403)
        require(type(peers) is dict and set(peers) == set(genesis["validators"]) - {self.validator},
                "particle-peer-membership-invalid")
        for url in peers.values():
            endpoint(url)
        require(len(set(peers.values())) == len(peers), "particle-peer-endpoint-duplicate")
        require(type(round_timeout) in (float, int) and 0.25 <= round_timeout <= 30, "particle-round-timeout-invalid")
        self.peers, self.round_timeout = dict(peers), round_timeout
        self.clock = clock or (lambda: time.time_ns() // 1000000)
        self.monotonic = monotonic or time.monotonic
        self.transport = transport or ParticleHTTP()
        self.owns_transport = transport is None
        self.core_factory = core_factory
        self.worker = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="particle-ledger")
        self.actor_slots = asyncio.Semaphore(16)
        self.actor_pending = set()
        self.core = None
        self.started, self.closed, self.closing, self.fatal = False, False, False, None
        self.mempool = OrderedDict()
        self.mempool_bytes = 0
        self.outboxes = {peer: asyncio.Queue(MAX_OUTBOX_ENTRIES) for peer in peers}
        self.peer_outbox_bytes = {peer: 0 for peer in peers}
        self.outbox_bytes = self.outbox_count = 0
        self.requests = set()
        self.replays = OrderedDict()
        self.peer_buckets = {}
        self.tasks = set()
        self.active_height = False
        self.last_status = {"height": 1, "round": 0, "step": "propose", "halted": False, "canPropose": False}
        self.ingress = asyncio.Semaphore(8)

    async def _actor(self, function, *args):
        require(not self.closed, "particle-runtime-closed", 503)
        try:
            await asyncio.wait_for(self.actor_slots.acquire(), 0.1)
        except TimeoutError as error:
            raise SettlementError("particle-runtime-busy", 503) from error
        loop = asyncio.get_running_loop()
        if self.closed:
            self.actor_slots.release()
            raise SettlementError("particle-runtime-closed", 503)
        try:
            future = self.worker.submit(function, *args)
        except BaseException:
            self.actor_slots.release()
            raise
        self.actor_pending.add(future)

        def done(completed):
            def release():
                self.actor_pending.discard(completed)
                self.actor_slots.release()
            try:
                loop.call_soon_threadsafe(release)
            except RuntimeError:
                pass
        future.add_done_callback(done)
        return await asyncio.shield(asyncio.wrap_future(future))

    def _open(self):
        from .particle_bft import ParticleBFT
        async def initialize():
            await self.executor.open()
            require(self.executor.configuration_hash == self.genesis["configurationHash"]
                    and self.executor.service.ledger_id == self.genesis["ledgerId"], "particle-execution-genesis-mismatch", 503)
            initial = await self.executor.init_chain(self.genesis["chainId"], self.genesis["genesisTimeMs"],
                                                   self.genesis["configurationHash"])
            # At height zero this binds the exact original economic state. On
            # restart core recovery verifies the durable head instead.
            if self.executor.info()["height"] == 0:
                require("sha256:256:" + initial.hex() == self.genesis["initialAppHash"], "particle-initial-state-mismatch", 503)
        try:
            asyncio.run(initialize())
            cls = self.core_factory or ParticleBFT
            self.core = cls(self.executor, self.genesis, self.key, clock_ms=self.clock,
                            monotonic=self.monotonic, round_timeout=self.round_timeout)
            return self.core.status()
        except BaseException:
            self.executor.store.close()
            raise

    async def start(self, *, background=True):
        require(not self.started and not self.closed, "particle-runtime-already-started", 503)
        self.last_status = await self._actor(self._open)
        self.started = True
        logger.info("Particle validator started at committed height %s", self.last_status["height"] - 1)
        if background:
            for coroutine in (self._drive_loop(), self._sync_loop(), *(self._send_loop(peer) for peer in self.peers)):
                task = asyncio.create_task(coroutine)
                self.tasks.add(task)
                task.add_done_callback(self.tasks.discard)

    def status(self):
        return {"protocol": PROTOCOL, "genesisHash": self.genesis_hash, "genesis": parse_packet(canonical_packet(self.genesis)),
                "ledgerId": self.genesis["ledgerId"], "validator": self.validator,
                "height": max(0, self.last_status["height"] - 1), "round": self.last_status["round"],
                "ready": self.started and not self.closed and self.fatal is None and not self.last_status.get("halted", False),
                "mempoolEntries": len(self.mempool), "mempoolBytes": self.mempool_bytes,
                "halted": self.fatal is not None or self.last_status.get("halted", False)}

    def _check_ready(self):
        require(self.started and not self.closed and not self.closing and self.fatal is None and not self.last_status.get("halted", False),
                "particle-runtime-unavailable", 503)

    def _signed_transport(self, method, params):
        return sign_message({"format": TRANSPORT_FORMAT, "chainId": self.genesis["chainId"],
            "genesisHash": self.genesis_hash, "validator": self.validator, "method": method,
            "params": params, "issuedAt": self.clock(), "nonce": secrets.token_hex(16)}, self.key)

    def _authenticate_peer(self, packet):
        body = verify_message(packet, self.genesis, TRANSPORT_FORMAT)
        exact(body, {"format", "chainId", "genesisHash", "validator", "method", "params", "issuedAt", "nonce"})
        require(body["validator"] in self.peers and type(body["method"]) is str and type(body["params"]) is dict,
                "particle-peer-request-invalid", 403)
        now = self.monotonic()
        tokens, updated = self.peer_buckets.get(body["validator"], (64.0, now))
        tokens = min(64.0, tokens + max(0.0, now - updated) * 16.0)
        require(tokens >= 1, "particle-peer-rate-limit", 429)
        self.peer_buckets[body["validator"]] = (tokens - 1, now)
        issued = integer(body["issuedAt"])
        require(abs(self.clock() - issued) <= 30000 and type(body["nonce"]) is str
                and re.fullmatch(r"[0-9a-f]{32}", body["nonce"]), "particle-peer-request-expired", 403)
        cutoff = now - 60
        while self.replays and next(iter(self.replays.values())) < cutoff:
            self.replays.popitem(last=False)
        key = (body["validator"], body["nonce"])
        require(key not in self.replays, "particle-peer-request-replay", 409)
        require(len(self.replays) < 4096, "particle-peer-replay-capacity", 503)
        self.replays[key] = now
        return body["method"], body["params"]

    def _enqueue(self, peer, raw):
        queue = self.outboxes[peer]
        # Each of the three explicit peers has a fixed share. A stalled peer
        # cannot consume the slots or bytes needed to reach the other two.
        if (queue.qsize() >= MAX_OUTBOX_ENTRIES // 3
                or self.peer_outbox_bytes[peer] + len(raw) > MAX_OUTBOX_BYTES // 3):
            return False
        queue.put_nowait(raw)
        self.outbox_bytes += len(raw)
        self.peer_outbox_bytes[peer] += len(raw)
        self.outbox_count += 1
        return True

    async def _emit(self, messages):
        for message in messages:
            # Canonicalize once before queueing, so no later core mutation can
            # change a message already admitted against the byte allowance.
            raw = canonical_packet(message).encode()
            for peer in self.peers:
                # Missing messages recover through round changes or block
                # sync; they never authorize a unilateral commit.
                self._enqueue(peer, raw)

    def _core_receive(self, message):
        messages = self.core.receive(message)
        return messages, self.core.status()

    async def receive(self, message):
        self._check_ready()
        before = self.last_status["height"]
        messages, self.last_status = await self._actor(self._core_receive, message)
        message_height = message.get("body", {}).get("height") if type(message) is dict else None
        self.active_height = self.last_status["height"] == before and (self.active_height or message_height == before)
        await self._emit(messages)
        return {"accepted": True, "height": self.last_status["height"] - 1}

    def _check_request(self, raw, minimum_height):
        _, body, _ = self.executor.check(raw)
        require(body["action"] in FINANCIAL_ACTIONS, "quorum-action-not-supported", 400)
        require(minimum_height <= self.core.status()["height"] - 1, "particle-node-behind-trust", 503)
        located = self.core.find_transaction(raw)
        return located, body

    async def submit(self, envelope, minimum_height=0, *, relay=True):
        self._check_ready()
        integer(minimum_height)
        raw = canonical_request(envelope).encode()
        require(0 < len(raw) <= MAX_RECOVERY_BYTES, "quorum-transaction-too-large", 413)
        located, _ = await self._actor(self._check_request, raw, minimum_height)
        if located is not None and located["height"] >= minimum_height:
            return {"accepted": True, "committed": True}
        key = hashlib.sha256(raw).hexdigest()
        previous = self.mempool.get(key)
        if previous is None or previous[1] < minimum_height:
            if previous is None:
                require(len(self.mempool) < MAX_MEMPOOL_ENTRIES and self.mempool_bytes + len(raw) <= MAX_MEMPOOL_BYTES,
                        "particle-mempool-capacity", 503)
            if relay:
                packet = canonical_packet({"transaction": b64(raw), "minimumHeight": minimum_height}).encode()
                for peer in self.peers:
                    self._enqueue(peer, packet)
            self.mempool[key] = (raw, minimum_height)
            if previous is None:
                self.mempool_bytes += len(raw)
        self.active_height = True
        return {"accepted": True, "committed": False}

    def _drive(self, entries, active):
        status = self.core.status()
        committed = status["height"] - 1
        latest = self.core.block(committed) if committed else None
        confirmation = bool(latest and latest["block"]["header"]["transactionCount"])
        remaining = []
        for key, (raw, minimum) in entries:
            found = self.core.find_transaction(raw)
            if found is None or found["height"] < minimum:
                remaining.append((key, raw, minimum))
        work = bool(remaining) or confirmation or active
        messages = self.core.tick() if work else []
        status = self.core.status()
        selected, size = [], 0
        if status.get("canPropose") and (remaining or confirmation):
            for _, raw, _ in remaining:
                if len(selected) == MAX_BLOCK_TRANSACTIONS or size + len(raw) > MAX_BLOCK_BYTES:
                    break
                selected.append(raw); size += len(raw)
            try:
                messages.extend(self.core.propose(selected))
            except SettlementError as error:
                # A valid parent may be ahead of our clock. Wait until local
                # time catches up without weakening the future-time bound.
                if error.code == "particle-bft-ordinary-history-capacity":
                    recovery, recovery_size = [], 0
                    for _, raw, _ in remaining:
                        if parse_packet(raw)["body"]["action"] not in RECOVERY_ACTIONS:
                            continue
                        if len(recovery) == MAX_BLOCK_TRANSACTIONS or recovery_size + len(raw) > MAX_BLOCK_BYTES:
                            break
                        recovery.append(raw); recovery_size += len(raw)
                    if recovery or confirmation:
                        try:
                            messages.extend(self.core.propose(recovery))
                        except SettlementError as retry_error:
                            if retry_error.code not in ("particle-bft-block-future", "particle-bft-ordinary-history-capacity"):
                                raise
                elif error.code != "particle-bft-block-future":
                    raise
        current = self.core.status()
        return messages, current, {key for key, _, _ in remaining}, work and current["height"] == status["height"]

    async def drive_once(self):
        self._check_ready()
        before = self.last_status["height"]
        snapshot = list(self.mempool.items())
        messages, self.last_status, keep, active = await self._actor(self._drive, snapshot, self.active_height)
        for key, snapshot_value in snapshot:
            if key not in keep and self.mempool.get(key) == snapshot_value:
                previous = self.mempool.pop(key, None)
                if previous is not None:
                    self.mempool_bytes -= len(previous[0])
        self.active_height = active if self.last_status["height"] == before else False
        await self._emit(messages)

    async def _drive_loop(self):
        try:
            while not self.closed:
                await self.drive_once()
                await asyncio.sleep(0.1)
        except asyncio.CancelledError:
            raise
        except BaseException as error:
            self.fatal = type(error).__name__
            logger.error("Particle validator drive halted: %s", getattr(error, "code", type(error).__name__))

    async def _send_loop(self, peer):
        queue = self.outboxes[peer]
        while not self.closed:
            raw = await queue.get()
            self.outbox_bytes -= len(raw)
            self.peer_outbox_bytes[peer] -= len(raw)
            self.outbox_count -= 1
            try:
                value = parse_packet(raw)
                method, params = ("transaction", value) if set(value) == {"transaction", "minimumHeight"} else ("message", {"message": value})
                await self.transport.call(self.peers[peer], self._signed_transport(method, params))
            except (SettlementError, OSError, TimeoutError):
                pass
            finally:
                queue.task_done()

    def _sync_commit(self, value):
        messages = self.core.commit_from_peer(value["block"], value["certificate"])
        return messages, self.core.status()

    async def sync_once(self):
        self._check_ready()
        # A lagging node imports only the immediately next certified block,
        # replaying it through the same deterministic executor and atomic commit.
        for peer, url in self.peers.items():
            try:
                result = await self.transport.call(url, self._signed_transport("block", {"height": self.last_status["height"]}))
                if result.get("available") is not True:
                    continue
                exact(result, {"available", "block", "certificate"})
                messages, self.last_status = await self._actor(self._sync_commit, result)
                self.active_height = False
                await self._emit(messages)
                break
            except (SettlementError, OSError, TimeoutError):
                continue

    async def _sync_loop(self):
        while not self.closed:
            await self.sync_once()
            await asyncio.sleep(1)

    def _checkpoint(self, height, full):
        value = self.core.block(height)
        if value is None:
            return {"available": False}
        if full:
            return {"available": True, "block": value["block"], "certificate": value["certificate"]}
        return {"available": True, "header": value["block"]["header"], "certificate": value["certificate"]}

    def _result(self, raw, minimum):
        located, _ = self._check_request(raw, minimum)
        if located is None or located["height"] < minimum:
            return {"available": False, "pending": False}
        current, following = self.core.block(located["height"]), self.core.block(located["height"] + 1)
        if current is None or following is None:
            return {"available": False, "pending": True}
        rows = self.core.results(located["height"])
        result = rows[located["index"]]
        require(result["code"] == 0, "quorum-request-rejected", 400)
        body = parse_packet(unb64(result["data"]))
        proof = build_proof(current["block"], current["certificate"], following["block"], following["certificate"],
                            located["index"], rows)
        response = {"body": body, "finality": proof}
        canonical_packet(response)
        return {"available": True, "response": response}

    async def rpc(self, packet):
        self._check_ready()
        task = asyncio.current_task()
        self.requests.add(task)
        try:
            return await self._dispatch(packet)
        finally:
            self.requests.discard(task)

    async def _dispatch(self, packet):
        canonical_packet(packet)
        private = type(packet) is dict and "signature" in packet
        if private:
            method, params = self._authenticate_peer(packet)
        else:
            exact(packet, {"method", "params"})
            method, params = packet["method"], packet["params"]
            require(type(method) is str and type(params) is dict, "particle-rpc-request-invalid")
        if method == "status":
            exact(params, set())
            return self.status()
        if method == "checkpoint":
            exact(params, {"height"})
            return await self._actor(self._checkpoint, integer(params["height"], 1), False)
        if method in ("submit", "result"):
            exact(params, {"request"}, {"minimumHeight"})
            minimum = integer(params.get("minimumHeight", 0))
            if method == "submit":
                return await self.submit(params["request"], minimum)
            return await self._actor(self._result, canonical_request(params["request"]).encode(), minimum)
        require(private, "particle-peer-authentication-required", 403)
        if method == "block":
            exact(params, {"height"})
            return await self._actor(self._checkpoint, integer(params["height"], 1), True)
        if method == "message":
            exact(params, {"message"})
            return await self.receive(params["message"])
        if method == "transaction":
            exact(params, {"transaction", "minimumHeight"})
            return await self.submit(parse_packet(unb64(params["transaction"])), integer(params["minimumHeight"]), relay=False)
        raise SettlementError("particle-rpc-method-invalid", 404)

    async def close(self):
        if self.closed:
            return
        self.closing = True
        tasks = tuple(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.gather(*(task for task in tuple(self.requests) if task is not asyncio.current_task()), return_exceptions=True)
        # Closing the SQLite connection is itself queued on its owning worker,
        # after every previously submitted action. Cancellation never races it.
        await self._actor(self.executor.store.close)
        self.closed, self.started = True, False
        self.mempool.clear(); self.mempool_bytes = 0
        for queue in self.outboxes.values():
            while not queue.empty():
                queue.get_nowait(); queue.task_done()
        self.outbox_bytes = self.outbox_count = 0
        self.peer_outbox_bytes = {peer: 0 for peer in self.peers}
        self.worker.shutdown(wait=False, cancel_futures=True)
        if self.owns_transport:
            await self.transport.close()
        logger.info("Particle validator stopped")


def create_particle_router():
    router = APIRouter()

    @router.post(RPC_PATH)
    async def consensus(request: Request):
        runtime = getattr(request.app.state, "particle_consensus", None)
        if runtime is None:
            return JSONResponse({"error": "particle-consensus-disabled"}, status_code=503)
        acquired = False
        try:
            await asyncio.wait_for(runtime.ingress.acquire(), 0.1)
            acquired = True
            async with asyncio.timeout(10):
                raw = bytearray()
                async for chunk in request.stream():
                    require(len(raw) + len(chunk) <= MAX_PACKET_BYTES, "particle-rpc-request-too-large", 413)
                    raw.extend(chunk)
                result = await runtime.rpc(parse_packet(bytes(raw)))
                canonical_packet({"result": result})
                return JSONResponse({"result": result})
        except SettlementError as error:
            return JSONResponse({"error": error.code}, status_code=error.status)
        except TimeoutError:
            return JSONResponse({"error": "particle-rpc-timeout"}, status_code=503)
        finally:
            if acquired:
                runtime.ingress.release()
    return router
