# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Optional local QR presentation. Public requests never grant spending authority."""
from __future__ import annotations

import json
import re
from urllib.parse import quote, unquote_to_bytes

from .contracts import SettlementError, exact, identifier, integer, parse_json, passport_id, require, units

REQUEST_FORMAT = "particle-currency-payment-request-v1"
CODE_FORMAT = "particle-currency-payment-code-v1"
PREFIX = "particle-pay:v1:"
FIELDS = ("format", "networkId", "assetId", "decimals", "passportId", "amount", "issuedAt", "expiresAt")
MAX_JSON_BYTES = 4096
MAX_URI_BYTES = MAX_JSON_BYTES * 3
MAX_LIFETIME_MS = 7 * 86400000
MAX_QR_SIDE = 185


def payment_request_uri(body):
    """Browser JSON.stringify + encodeURIComponent parity for the fixed public fields."""
    exact(body, FIELDS)
    text = json.dumps({key: body[key] for key in FIELDS}, separators=(",", ":"), ensure_ascii=False)
    return PREFIX + quote(text, safe="~!*'()-._")


def parse_payment_request_uri(uri, network_id, owner, now):
    require(type(uri) is str and uri.isascii() and len(uri) <= MAX_URI_BYTES and uri.startswith(PREFIX), "payment-request-uri-invalid")
    encoded = uri[len(PREFIX):]
    require(not re.search(r"%(?![0-9a-fA-F]{2})", encoded), "payment-request-encoding-invalid")
    raw = unquote_to_bytes(encoded)
    require(len(raw) <= MAX_JSON_BYTES, "payment-request-too-large", 413)
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError as error:
        raise SettlementError("payment-request-encoding-invalid") from error
    body = exact(parse_json(text), FIELDS)
    require(body["format"] == REQUEST_FORMAT, "payment-request-format-invalid")
    require(body["networkId"] == network_id, "payment-request-network-mismatch")
    require(passport_id(body["passportId"]) == owner, "payment-request-passport-mismatch", 403)
    identifier(body["assetId"])
    integer(body["decimals"], 0, 18)
    if body["amount"] is not None:
        units(body["amount"])
    integer(now); integer(body["issuedAt"]); integer(body["expiresAt"])
    require(body["issuedAt"] <= now + 30000 and body["issuedAt"] < body["expiresAt"] <= body["issuedAt"] + MAX_LIFETIME_MS
            and now < body["expiresAt"], "payment-request-expired")
    return body


def _load_encoder():
    # OpenCV is already used by project tools. It remains optional for servers.
    try:
        import cv2
        if all(hasattr(cv2, name) for name in ("QRCodeEncoder_Params", "QRCodeEncoder_create", "QRCodeDetector")):
            return cv2
    except (ImportError, OSError, AttributeError):
        return None
    return None


def _encode_verified(codec, uri):
    """Some installed OpenCV versions emit undecodable auto-version matrices."""
    version = 0
    for _ in range(3):
        parameters = codec.QRCodeEncoder_Params()
        parameters.correction_level = codec.QRCodeEncoder_CORRECT_LEVEL_M
        parameters.mode = codec.QRCodeEncoder_MODE_BYTE
        parameters.version = version
        matrix = codec.QRCodeEncoder_create(parameters).encode(uri)
        require(getattr(matrix, "ndim", None) == 2 and matrix.shape[0] == matrix.shape[1]
                and 21 <= matrix.shape[0] <= MAX_QR_SIDE, "payment-request-code-invalid", 503)
        require(bool(((matrix == 0) | (matrix == 255)).all()), "payment-request-code-invalid", 503)
        image = codec.copyMakeBorder(matrix, 4, 4, 4, 4, codec.BORDER_CONSTANT, value=255)
        image = codec.resize(image, None, fx=5, fy=5, interpolation=codec.INTER_NEAREST)
        decoded, _, _ = codec.QRCodeDetector().detectAndDecode(image)
        if decoded == uri:
            return matrix
        # The OpenCV encoder includes a two-module quiet zone on each edge.
        version = (matrix.shape[0] - 21) // 4 + 1
        if version > 40:
            break
    return None


def payment_request_code(service, db, payload, identity, request_digest, now):
    exact(payload, {"uri"})
    uri = payload["uri"]
    body = parse_payment_request_uri(uri, service.config.network_id, identity["passportId"], now)
    asset = service.assets.get(db, body["assetId"])
    require(asset["decimals"] == body["decimals"], "payment-request-precision-mismatch")
    result = {"format": CODE_FORMAT, "available": False, "networkId": service.config.network_id,
              "uri": uri, "matrix": None, "reason": "qr-encoder-unavailable"}
    encoder = _load_encoder()
    if encoder is None:
        return result
    # Work is bounded by both public-field limits and the encoder's QR capacity.
    try:
        matrix = _encode_verified(encoder, uri)
    except Exception:
        return result
    if matrix is None:
        return result
    result.update(available=True, matrix=["".join("1" if int(cell) == 0 else "0" for cell in row) for row in matrix], reason=None)
    return result
