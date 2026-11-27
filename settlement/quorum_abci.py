# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""CometBFT v0.38.26 ABCI socket transport with bounded protobuf messages.

Only the official ABCI request/response fields used by this application are
decoded. Unknown wire fields are skipped; unknown methods fail closed. No
generated protobuf runtime, consensus implementation or state-sync shortcut.
"""
import asyncio
import json
import logging

from .cometbft import _bytes, _number, _varint
from .contracts import SettlementError, canonical, require
from .quorum_executor import MAX_BLOCK_BYTES, MAX_BLOCK_TRANSACTIONS, MAX_TRANSACTION_BYTES, VERSION

COMET_VERSION = "0.38.26"
MAX_FRAME = 16 * 1024 * 1024
MAX_FIELDS = 4096
logger = logging.getLogger(__name__)


def decode_varint(raw, offset=0):
    value = 0
    for index in range(10):
        require(offset + index < len(raw), "abci-truncated-varint")
        byte = raw[offset + index]
        require(index < 9 or byte <= 1, "abci-varint-overflow")
        value |= (byte & 127) << (index * 7)
        if byte < 128:
            require(index == 0 or byte != 0, "abci-noncanonical-varint")
            return value, offset + index + 1
    raise SettlementError("abci-varint-overflow")


def decode_message(raw):
    require(type(raw) is bytes and len(raw) <= MAX_FRAME, "abci-message-too-large")
    fields, offset, count = {}, 0, 0
    while offset < len(raw):
        tag, offset = decode_varint(raw, offset)
        number, wire = tag >> 3, tag & 7
        count += 1
        require(0 < number < 1 << 29 and count <= MAX_FIELDS, "abci-fields-invalid")
        if wire == 0:
            value, offset = decode_varint(raw, offset)
        elif wire in (1, 2, 5):
            length = 8 if wire == 1 else 4
            if wire == 2:
                length, offset = decode_varint(raw, offset)
            require(length <= MAX_FRAME and offset + length <= len(raw), "abci-field-truncated")
            value, offset = raw[offset:offset + length], offset + length
        else:
            raise SettlementError("abci-wire-type-invalid")
        fields.setdefault(number, []).append((wire, value))
    return fields


def field(fields, number, wire=2, default=b""):
    values = fields.get(number, [])
    require(len(values) <= 1 and (not values or values[0][0] == wire), "abci-field-type-invalid")
    return values[0][1] if values else default


def repeated(fields, number, maximum=MAX_BLOCK_TRANSACTIONS):
    values = fields.get(number, [])
    require(len(values) <= maximum and all(wire == 2 for wire, _ in values), "abci-repeated-field-invalid")
    return [value for _, value in values]


def timestamp_ms(raw):
    fields = decode_message(raw)
    seconds, nanos = field(fields, 1, 0, 0), field(fields, 2, 0, 0)
    require(seconds < 1 << 63 and nanos < 1000000000, "abci-timestamp-invalid")
    return seconds * 1000 + nanos // 1000000


def encode_result(value):
    require(type(value["data"]) is bytes and len(value["data"]) <= MAX_TRANSACTION_BYTES, "quorum-result-too-large", 503)
    return (_number(1, value["code"]) + _bytes(2, value["data"])
            + _number(5, value["gas_wanted"]) + _number(6, value["gas_used"]))


async def read_frame(reader):
    prefix = bytearray()
    for index in range(10):
        byte = (await reader.readexactly(1))[0]
        prefix.append(byte)
        if byte < 128:
            length, _ = decode_varint(bytes(prefix))
            require(0 < length <= MAX_FRAME, "abci-frame-too-large")
            return await reader.readexactly(length)
    raise SettlementError("abci-frame-varint-invalid")


class ABCIApplication:
    def __init__(self, executor, approved_validators):
        self.executor = executor
        self.approved_validators = sorted(approved_validators)
        require(1 <= len(self.approved_validators) <= 128 and len({key for key, _ in self.approved_validators}) == len(self.approved_validators)
                and all(type(key) is bytes and len(key) == 32 and type(power) is int and power > 0 for key, power in self.approved_validators), "quorum-approved-validators-invalid")
        self.lock = asyncio.Lock()
        self.connections = set()
        self.pending_owner = None
        self.server = None

    def _transactions(self, values, time_ms):
        require(len(values) <= MAX_BLOCK_TRANSACTIONS and sum(map(len, values)) <= MAX_BLOCK_BYTES, "quorum-block-too-large")
        for value in values:
            self.executor.check(value, time_ms)
        return values

    async def dispatch(self, message, owner=None):
        outer = decode_message(message)
        require(len(outer) == 1, "abci-method-invalid")
        method = next(iter(outer))
        data = decode_message(field(outer, method))
        if method == 1:  # Echo
            return _bytes(2, _bytes(1, field(data, 1)), True)
        if method == 2:  # Flush
            return _bytes(3, b"", True)
        if method == 3:  # Info
            version = field(data, 1).decode("utf-8")
            require(version in ("", COMET_VERSION), "quorum-comet-version-mismatch", 503)
            info = self.executor.info()
            payload = _bytes(1, VERSION.encode()) + _bytes(2, COMET_VERSION.encode()) + _number(3, 1)
            payload += _number(4, info["height"]) + _bytes(5, info["appHash"])
            return _bytes(4, payload, True)
        if method == 5:  # InitChain
            require(field(data, 6, 0, 1) == 1, "quorum-initial-height-unsupported")
            actual = []
            for raw in repeated(data, 4, 128):
                update = decode_message(raw)
                key = decode_message(field(update, 1))
                require(set(key) == {1}, "quorum-validator-algorithm-unsupported")
                actual.append((field(key, 1), field(update, 2, 0, 0)))
            require(sorted(actual) == self.approved_validators, "quorum-genesis-validators-mismatch", 503)
            app_state = json.loads(field(data, 5).decode("utf-8"))
            require(type(app_state) is dict and set(app_state) == {"configurationHash"}, "quorum-genesis-app-state-invalid")
            digest = await self.executor.init_chain(field(data, 2).decode("utf-8"), timestamp_ms(field(data, 1)), app_state["configurationHash"])
            return _bytes(6, _bytes(3, digest), True)
        if method == 8:  # CheckTx is observation only.
            try:
                self.executor.check(field(data, 1))
                result = b""
            except SettlementError:
                result = _number(1, 1)
            return _bytes(9, result, True)
        if method == 16:  # PrepareProposal preserves accepted input order.
            maximum = min(field(data, 1, 0, 0), MAX_BLOCK_BYTES)
            stamp, used, selected = timestamp_ms(field(data, 6)), 0, []
            for raw in repeated(data, 2, MAX_FIELDS):
                if len(selected) >= MAX_BLOCK_TRANSACTIONS or used + len(raw) > maximum:
                    continue
                try:
                    self.executor.check(raw, stamp)
                except SettlementError:
                    continue
                selected.append(raw)
                used += len(raw)
            return _bytes(17, b"".join(_bytes(1, raw, True) for raw in selected), True)
        if method == 17:  # ProcessProposal must not consume outputs or persist identity.
            try:
                self._transactions(repeated(data, 1), timestamp_ms(field(data, 6)))
                status = 1
            except SettlementError:
                status = 2
            return _bytes(18, _number(1, status), True)
        if method == 20:  # FinalizeBlock is the only command execution path.
            require(self.pending_owner in (None, owner), "quorum-finalize-owner-conflict", 503)
            value = self.executor.finalize(height=field(data, 5, 0, 0), block_hash=field(data, 4),
                time_ms=timestamp_ms(field(data, 6)), transactions=repeated(data, 1))
            self.pending_owner = owner
            result = b"".join(_bytes(2, encode_result(row), True) for row in value["txResults"]) + _bytes(5, value["appHash"])
            require(len(result) <= MAX_FRAME - 16, "abci-result-too-large", 503)
            return _bytes(21, result, True)
        if method == 11:  # Commit has no app_hash field in ABCI++.
            require(self.pending_owner == owner, "quorum-commit-owner-conflict", 503)
            self.executor.commit()
            self.pending_owner = None
            return _bytes(12, b"", True)  # retain_height=0 preserves history.
        if method == 6:
            # Financial reads are authenticated finalized commands. This endpoint
            # exposes only public process identity and has no state-proof shortcut.
            path = field(data, 2)
            info = self.executor.info()
            value = canonical({"version": VERSION, "chainId": self.executor.chain_id,
                               "ledgerId": self.executor.service.ledger_id}).encode()
            result = _bytes(7, value) + _number(9, info["height"]) if path == b"/particle/info" else _number(1, 1)
            return _bytes(7, result, True)
        if method == 12:
            return _bytes(13, b"", True)  # No snapshots are advertised.
        if method == 13:
            return _bytes(14, _number(1, 3), True)  # OfferSnapshot REJECT.
        if method == 14:
            return _bytes(15, b"", True)
        if method == 15:
            return _bytes(16, _number(1, 2), True)  # ApplySnapshotChunk ABORT.
        if method == 18:
            return _bytes(19, b"", True)  # Vote extensions disabled in genesis.
        if method == 19:
            # RequestVerifyVoteExtension.vote_extension is field 4.
            return _bytes(20, _number(1, 1 if not field(data, 4) else 2), True)
        raise SettlementError("abci-method-unsupported")

    async def _connection(self, reader, writer):
        if len(self.connections) >= 4:
            writer.close()
            await writer.wait_closed()
            return
        self.connections.add(writer)
        try:
            while True:
                request = await read_frame(reader)
                async with self.lock:
                    response = await self.dispatch(request, writer)
                writer.write(_varint(len(response)) + response)
                await writer.drain()
        except asyncio.IncompleteReadError:
            pass
        except (SettlementError, UnicodeError, ValueError) as error:
            logger.error("ABCI request rejected: %s", getattr(error, "code", type(error).__name__))
            response = _bytes(1, _bytes(1, b"ABCI request rejected"), True)
            writer.write(_varint(len(response)) + response)
            await writer.drain()
        finally:
            async with self.lock:
                if self.pending_owner is writer:
                    self.executor.abort()
                    self.pending_owner = None
            self.connections.discard(writer)
            writer.close()
            await writer.wait_closed()

    async def start(self, port):
        require(type(port) is int and 1024 <= port <= 65535, "quorum-abci-port-invalid")
        self.server = await asyncio.start_server(self._connection, "127.0.0.1", port, limit=MAX_FRAME + 16)
        return self.server

    async def close(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
        for writer in tuple(self.connections):
            writer.close()
        if self.pending_owner is not None:
            self.executor.abort()
            self.pending_owner = None
