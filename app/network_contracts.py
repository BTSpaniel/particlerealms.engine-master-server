# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Provider-neutral, bounded signed network descriptors and aggregate reports."""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit, urlunsplit

from settlement.contracts import SettlementError, canonical, signing_bytes
from .session_crypto import verify_signature

DESCRIPTOR_FORMAT = "particle-network-descriptor-v1"
REPORT_FORMAT = "particle-supply-report-v2"
DAY_MS = 86_400_000
HASH = re.compile(r"sha256:256:[0-9a-f]{64}\Z")
KEY = re.compile(r"04[0-9a-f]{128}\Z")
TOKEN = re.compile(r"[A-Za-z0-9._:/-]{1,256}\Z")
QUANTITY = re.compile(r"0|[1-9][0-9]{0,77}\Z")


class RegistryError(ValueError):
    def __init__(self, code: str, status: int = 400):
        super().__init__(code)
        self.code, self.status = code, status


def require(condition, code, status=400):
    if not condition:
        raise RegistryError(code, status)


def exact(value, required, optional=()):
    require(type(value) is dict and set(required) <= value.keys() <= set(required) | set(optional), "registry-fields-invalid")
    return value


def token(value):
    require(type(value) is str and TOKEN.fullmatch(value), "registry-identifier-invalid")
    return value


def digest(value):
    require(type(value) is str and HASH.fullmatch(value), "registry-digest-invalid")
    return value


def integer(value, minimum=0, maximum=2**53 - 1):
    require(type(value) is int and minimum <= value <= maximum, "registry-integer-invalid")
    return value


def quantity(value):
    require(type(value) is str and QUANTITY.fullmatch(value), "registry-quantity-invalid")
    return int(value)


def asset_identity(value):
    exact(value, {"issuerLedgerId", "assetId"})
    return digest(value["issuerLedgerId"]), token(value["assetId"])


def endpoint(value):
    require(type(value) is str and len(value) <= 2048, "registry-endpoint-invalid")
    try:
        parsed = urlsplit(value)
        parsed.port
    except ValueError as exc:
        raise RegistryError("registry-endpoint-invalid") from exc
    require(parsed.hostname and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment
            and (parsed.scheme == "https" or parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}),
            "registry-endpoint-invalid")
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def verify_signed(body, public_key, signature, domain, schema):
    require(type(public_key) is str and KEY.fullmatch(public_key) and type(signature) is str
            and re.fullmatch(r"[0-9a-f]{128}", signature), "registry-signature-invalid", 401)
    require(verify_signature(bytes.fromhex(public_key), signing_bytes(body, domain, schema), bytes.fromhex(signature)),
            "registry-signature-invalid", 401)


def descriptor(envelope, trusted_roots, now):
    canonical(envelope)
    exact(envelope, {"body", "signature"})
    body = exact(envelope["body"], {"format", "networkId", "networkRootId", "ledgerId", "label", "revision", "issuedAt",
                                     "expiresAt", "endpoints", "settlement", "pricingPolicyRevision"})
    require(body["format"] == DESCRIPTOR_FORMAT, "registry-descriptor-format")
    for field in ("networkId", "networkRootId"):
        token(body[field])
    if type(body["pricingPolicyRevision"]) is int:
        integer(body["pricingPolicyRevision"], 1)
    else:
        token(body["pricingPolicyRevision"])
    digest(body["ledgerId"])
    require(type(body["label"]) is str and 0 < len(body["label"].strip()) <= 128, "registry-label-invalid")
    integer(body["revision"], 1)
    integer(body["issuedAt"]); integer(body["expiresAt"])
    require(body["issuedAt"] <= now + 30_000 and body["expiresAt"] > max(now, body["issuedAt"]), "registry-descriptor-expired", 409)
    require(type(body["endpoints"]) is list and 1 <= len(body["endpoints"]) <= 8, "registry-endpoints-invalid")
    endpoints = [endpoint(value) for value in body["endpoints"]]
    require(len(set(endpoints)) == len(endpoints), "registry-endpoint-duplicate")
    settlement = body["settlement"]
    require(type(settlement) is dict, "registry-settlement-invalid")
    if settlement.get("mode") == "service":
        exact(settlement, {"mode", "servicePublicKeyHex"})
        require(type(settlement["servicePublicKeyHex"]) is str and KEY.fullmatch(settlement["servicePublicKeyHex"]), "registry-service-key-invalid")
    elif settlement.get("protocol") == "particle-bft-v1":
        from settlement.particle_finality import validate_trust
        require(settlement.get("mode") == "quorum", "registry-settlement-mode")
        try:
            validate_trust(settlement, now)
            require(settlement["genesis"]["ledgerId"] == body["ledgerId"], "registry-ledger-genesis-mismatch")
        except SettlementError as error:
            raise RegistryError(error.code, error.status) from error
    else:
        exact(settlement, {"mode", "chainId", "genesisHash", "trustedHeight", "trustedHash", "trustedAt", "trustingPeriodMs"})
        require(settlement["mode"] == "quorum", "registry-settlement-mode")
        token(settlement["chainId"]); integer(settlement["trustedHeight"], 1)
        digest(settlement["genesisHash"]); digest(settlement["trustedHash"])
        integer(settlement["trustedAt"])
        integer(settlement["trustingPeriodMs"], 1, 366 * 86400000)
        require(settlement["trustedAt"] <= now + 30000 and settlement["trustedAt"] + settlement["trustingPeriodMs"] > now,
                "registry-quorum-trust-expired", 409)
    signature = exact(envelope["signature"], {"publicKeyHex", "signatureHex"})
    trusted = trusted_roots.get(body["networkRootId"])
    require(trusted is not None, "registry-root-unapproved", 403)
    require(signature["publicKeyHex"] == trusted, "registry-root-key-mismatch", 403)
    verify_signed(body, trusted, signature["signatureHex"], "particle-network.descriptor", DESCRIPTOR_FORMAT)
    return body


def authority_identity(settlement):
    if settlement["mode"] == "service":
        return {"mode": "service", "servicePublicKeyHex": settlement["servicePublicKeyHex"]}
    if settlement.get("protocol") == "particle-bft-v1":
        return {key: settlement[key] for key in ("mode", "protocol", "chainId", "genesisHash")}
    return {key: settlement[key] for key in ("mode", "chainId", "genesisHash")}


def report_body(body, now):
    exact(body, {"format", "networkId", "ledgerId", "epoch", "periodStart", "periodEnd", "checkpoint", "assets"}, {"fx"})
    require(body["format"] == REPORT_FORMAT, "registry-report-format")
    token(body["networkId"]); digest(body["ledgerId"])
    integer(body["epoch"])
    require(body["periodStart"] == body["epoch"] * DAY_MS and body["periodEnd"] == (body["epoch"] + 1) * DAY_MS
            and type(body["periodStart"]) is int and type(body["periodEnd"]) is int and body["periodEnd"] <= now,
            "registry-report-period-invalid")
    checkpoint = exact(body["checkpoint"], {"height", "stateRoot"})
    integer(checkpoint["height"]); digest(checkpoint["stateRoot"])
    require(type(body["assets"]) is list and 1 <= len(body["assets"]) <= 256, "registry-report-assets-invalid")
    seen = set()
    for row in body["assets"]:
        exact(row, {"issuerLedgerId", "assetId", "symbol", "decimals", "supply", "spendable", "reserved", "holders", "balanceRoot",
                    "balanceTotal", "topHoldersShareBps", "created", "removed", "transactions", "payingOperators", "earningOperators",
                    "settledJobs", "volume", "fees"}, {"backing"})
        identity = digest(row["issuerLedgerId"]), token(row["assetId"])
        require(identity[0] == body["ledgerId"], "registry-foreign-supply-authority", 403)
        require(identity not in seen, "registry-report-asset-duplicate"); seen.add(identity)
        require(type(row["symbol"]) is str and 1 <= len(row["symbol"]) <= 128, "registry-symbol-invalid")
        integer(row["decimals"], 0, 18)
        amounts = {key: quantity(row[key]) for key in ("supply", "spendable", "reserved", "balanceTotal", "created", "removed", "volume", "fees")}
        require(amounts["supply"] == amounts["balanceTotal"] == amounts["spendable"] + amounts["reserved"], "registry-report-supply-inconsistent")
        require(type(row["balanceRoot"]) is str and re.fullmatch(r"[0-9a-f]{64}", row["balanceRoot"]), "registry-balance-root-invalid")
        for key in ("holders", "transactions", "payingOperators", "earningOperators", "settledJobs"):
            integer(row[key])
        integer(row["topHoldersShareBps"], 0, 10_000)
        if "backing" in row:
            backing = exact(row["backing"], {"underlying", "locked", "represented", "proofStatus", "commitments"})
            require(asset_identity(backing["underlying"]) != identity, "registry-backing-self-reference")
            if backing["locked"] is None:
                require(backing["proofStatus"] == "unverified", "registry-backing-unknown")
            else:
                quantity(backing["locked"])
            quantity(backing["represented"])
            require(backing["proofStatus"] in {"verified", "unverified"} and type(backing["commitments"]) is list
                    and len(backing["commitments"]) <= 256, "registry-backing-invalid")
            require(len(set(digest(value) for value in backing["commitments"])) == len(backing["commitments"]), "registry-backing-duplicate")
    fx = body.get("fx", [])
    require(type(fx) is list and len(fx) <= 128, "registry-fx-invalid")
    pairs = set()
    for row in fx:
        exact(row, {"base", "quote", "baseVolume", "quoteVolume", "trades"})
        pair = asset_identity(row["base"]), asset_identity(row["quote"])
        require(pair[0] != pair[1] and pair not in pairs, "registry-fx-pair-invalid"); pairs.add(pair)
        require(quantity(row["baseVolume"]) > 0 and quantity(row["quoteVolume"]) > 0, "registry-fx-volume-invalid")
        integer(row["trades"], 1)
    return body


def report_digest(body):
    # Network registration labels can differ while representing the same ledger.
    # Each envelope still authenticates networkId; only deduplication omits it.
    financial = {key: value for key, value in body.items() if key != "networkId"}
    return "sha256:256:" + hashlib.sha256(signing_bytes(financial, "particle-currency.supply-report", REPORT_FORMAT)).hexdigest()
