# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bounded RFC 8489/8656 UDP control probes for an isolated local coturn test."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import socket
import struct

COOKIE = 0x2112A442
ALLOCATE, PERMISSION, REFRESH = 0x0003, 0x0008, 0x0004
USERNAME, INTEGRITY, ERROR, REALM, NONCE = 0x0006, 0x0008, 0x0009, 0x0014, 0x0015
TRANSPORT, PEER, LIFETIME = 0x0019, 0x0012, 0x000D


def attribute(kind, value):
    if len(value) > 1024:
        raise ValueError("TURN probe attribute is too large")
    return struct.pack("!HH", kind, len(value)) + value + b"\0" * (-len(value) % 4)


def packet(kind, transaction, attributes, key=None):
    body = b"".join(attribute(*item) for item in attributes)
    if len(transaction) != 12 or len(body) > 4096:
        raise ValueError("TURN probe packet exceeds its fixed control budget")
    header = struct.pack("!HHI12s", kind, len(body) + (24 if key else 0), COOKIE, transaction)
    if key:
        body += attribute(INTEGRITY, hmac.new(key, header + body, hashlib.sha1).digest())
    return header + body


def parse_packet(raw, transaction, key=None):
    if len(raw) < 20 or len(raw) > 8192:
        raise ValueError("TURN response length is invalid")
    kind, size, cookie, received = struct.unpack("!HHI12s", raw[:20])
    if cookie != COOKIE or received != transaction or size != len(raw) - 20 or size % 4:
        raise ValueError("TURN response is not bound to this transaction")
    fields, seen, offset, authenticated, integrity_seen = {}, set(), 20, False, False
    while offset < len(raw):
        if offset + 4 > len(raw):
            raise ValueError("Truncated TURN attribute")
        name, length = struct.unpack("!HH", raw[offset:offset + 4])
        end = offset + 4 + length
        if end > len(raw) or name in seen:
            raise ValueError("Invalid or duplicate TURN attribute")
        seen.add(name)
        # RFC 8489 section 9: attributes after MESSAGE-INTEGRITY do not
        # contribute semantic fields. This probe uses only SHA-1 integrity;
        # a trailing FINGERPRINT cannot authorize an appended error code.
        if not integrity_seen:
            fields[name] = raw[offset + 4:end]
            if name == INTEGRITY:
                integrity_seen = True
                if key:
                    signed = raw[:2] + struct.pack("!H", end - 20) + raw[4:offset]
                    authenticated = length == 20 and hmac.compare_digest(fields[name], hmac.new(key, signed, hashlib.sha1).digest())
        offset = end + (-length % 4)
    if key and not authenticated:
        raise ValueError("TURN authenticated response integrity failed")
    error = fields.get(ERROR)
    code = (error[2] & 7) * 100 + error[3] if error and len(error) >= 4 else None
    return kind, fields, code


def xor_peer(address, port):
    raw = socket.inet_aton(address)
    return struct.pack("!BBH", 0, 1, port ^ (COOKIE >> 16)) + bytes(a ^ b for a, b in zip(raw, struct.pack("!I", COOKIE)))


class TurnProbe:
    def __init__(self, port, username, password):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.connect(("127.0.0.1", port))
        self.socket.settimeout(1)
        self.username, self.password = username, password
        self.realm = self.nonce = self.key = None
        self.requests = 0
        self.allocated = False

    def request(self, kind, attributes, *, authenticated=True):
        self.requests += 1
        if self.requests > 12:
            raise RuntimeError("TURN probe request budget exhausted")
        transaction = secrets.token_bytes(12)
        key = self.key if authenticated else None
        auth = [(USERNAME, self.username.encode()), (REALM, self.realm), (NONCE, self.nonce)] if key else []
        raw = packet(kind, transaction, [*attributes, *auth], key)
        self.socket.send(raw)
        response = self.socket.recv(8193)
        # Only authentication challenge/stale-nonce errors may omit integrity.
        # A private-peer 403 is an authenticated qualification result.
        parsed = parse_packet(response, transaction)
        if parsed[0] not in (kind | 0x0100, kind | 0x0110) or ((parsed[0] == (kind | 0x0110)) != (parsed[2] is not None)):
            raise ValueError("TURN response method or error class does not match the request")
        if key and (parsed[2] not in (401, 438) or INTEGRITY in parsed[1]):
            parsed = parse_packet(response, transaction, key)
        return parsed

    def allocate(self):
        _, fields, code = self.request(ALLOCATE, [(TRANSPORT, b"\x11\0\0\0")], authenticated=False)
        if code != 401 or REALM not in fields or NONCE not in fields:
            raise RuntimeError("TURN server did not challenge unauthenticated allocation")
        self.realm, self.nonce = fields[REALM], fields[NONCE]
        self.key = hashlib.md5(self.username.encode() + b":" + self.realm + b":" + self.password.encode()).digest()
        kind, _, code = self.request(ALLOCATE, [(TRANSPORT, b"\x11\0\0\0")])
        self.allocated = kind == 0x0103 and code is None
        return code

    def permission(self, address, port):
        if not self.allocated:
            raise RuntimeError("TURN permission requires an allocation")
        return self.request(PERMISSION, [(PEER, xor_peer(address, port))])[2]

    def close(self):
        try:
            if self.allocated:
                self.request(REFRESH, [(LIFETIME, b"\0\0\0\0")])
        except (OSError, ValueError, RuntimeError):
            pass
        finally:
            self.socket.close()
