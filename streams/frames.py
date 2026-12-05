# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
The relay's wire format, after the handshake: one binary WebSocket message is one frame.

    byte 0      the frame's type
    bytes 1-4   the stream's number, big-endian; the client chooses it
    the rest    the payload

    OPEN    client  port (2 bytes, big-endian), then the host as ASCII
    OPENED  relay   credit (4 bytes): how many bytes the relay will take on this stream
    FAILED  relay   reason (1 byte): the stream did not open
    DATA    both    bytes for the other end
    CREDIT  both    4 bytes: the sender will take this many more bytes
    END     both    the sender has no more bytes to send; the other direction stays open
    RESET   both    reason (1 byte): the stream is broken and gone

Credit runs both ways and is counted per stream. Neither end sends DATA it has
not been given credit for, so neither can make the other hold more than a
window's worth in memory.

The same format is written in ``engine/sim/machine/net/RelayConnector.js``.
"""

from __future__ import annotations

PROTOCOL = "particle-streams/1"

OPEN, OPENED, FAILED, DATA, CREDIT, END, RESET = 1, 2, 3, 4, 5, 6, 7
TYPES = frozenset((OPEN, OPENED, FAILED, DATA, CREDIT, END, RESET))

# Why a stream did not open, or broke.
REFUSED, UNREACHABLE, NOT_FOUND, DENIED, LIMIT, PROTOCOL_ERROR, BROKEN, IDLE = 1, 2, 3, 4, 5, 6, 7, 8

# The most bytes one DATA frame may carry, and one stream's window each way.
MAX_DATA = 16 * 1024
WINDOW = 64 * 1024
MAX_HOST = 253
HEADER = 5


class FrameError(ValueError):
    """A frame that is not in the format above."""


def encode(kind: int, stream: int, payload: bytes = b"") -> bytes:
    return bytes((kind,)) + stream.to_bytes(4, "big") + payload


def encode_open(stream: int, host: str, port: int) -> bytes:
    return encode(OPEN, stream, port.to_bytes(2, "big") + host.encode("ascii"))


def encode_number(kind: int, stream: int, number: int) -> bytes:
    return encode(kind, stream, number.to_bytes(4, "big"))


def encode_reason(kind: int, stream: int, reason: int) -> bytes:
    return encode(kind, stream, bytes((reason,)))


def decode(frame: bytes) -> tuple[int, int, bytes]:
    """A frame taken apart: its type, its stream and its payload. Raises FrameError."""
    if len(frame) < HEADER:
        raise FrameError("frame-too-short")
    kind = frame[0]
    if kind not in TYPES:
        raise FrameError("frame-type-unknown")
    stream = int.from_bytes(frame[1:5], "big")
    if stream == 0:
        raise FrameError("stream-zero")
    payload = frame[HEADER:]
    if kind == DATA and not 0 < len(payload) <= MAX_DATA:
        raise FrameError("data-size")
    if kind in (CREDIT, OPENED) and len(payload) != 4:
        raise FrameError("number-size")
    if kind in (FAILED, RESET) and len(payload) != 1:
        raise FrameError("reason-size")
    if kind == END and payload:
        raise FrameError("end-size")
    if kind == OPEN and not 3 <= len(payload) <= 2 + MAX_HOST:
        raise FrameError("open-size")
    return kind, stream, payload


def decode_open(payload: bytes) -> tuple[str, int]:
    """The host and port of an OPEN frame. The host is lower-cased and has no trailing dot."""
    port = int.from_bytes(payload[:2], "big")
    try:
        host = payload[2:].decode("ascii")
    except UnicodeDecodeError as error:
        raise FrameError("host-not-ascii") from error
    host = host.lower().rstrip(".")
    if not host or port == 0 or any(not (char.isalnum() or char in "-._") for char in host):
        raise FrameError("host-invalid")
    return host, port


def number(payload: bytes) -> int:
    return int.from_bytes(payload, "big")
