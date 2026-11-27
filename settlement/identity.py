# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Passport ownership verifier; reuses Particle's browser-compatible P256 verifier."""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .contracts import (REQUEST_FORMAT, RESPONSE_FORMAT, canonical, canonical_request, content_id, exact,
                        integer, passport_id, require, signing_bytes)

# The Masterserver's pure verifier, from the app package beside this one (the deployed tree and the
# repository alike hold settlement/ and app/ side by side). It is loaded from that fixed path, not input
# and not by name, so no other module called "app" on the import path can stand in for it.
_path = Path(__file__).resolve().parents[1] / "app" / "session_crypto.py"
_spec = importlib.util.spec_from_file_location("particle_session_crypto", _path)
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
verify_signature = _module.verify_signature


def public_key_hex(key):
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()


def sign_hex(key, message):
    r, s = utils.decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def fingerprint(key_hex):
    require(type(key_hex) is str and len(key_hex) == 130 and key_hex == key_hex.lower(), "public-key-invalid", 401)
    try:
        raw = bytes.fromhex(key_hex)
        require(raw[0] == 4, "public-key-invalid", 401)
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except (ValueError, IndexError) as error:
        from .contracts import SettlementError
        raise SettlementError("public-key-invalid", 401) from error
    return hashlib.sha256(raw).hexdigest()


def key_id(key_hex, kind="user"):
    material = {"type": kind, "control": {"keyAlgorithm": "ECDSA-P256-SHA256", "fingerprint": fingerprint(key_hex), "publicKeyHex": key_hex}}
    digest = hashlib.sha256(signing_bytes(material, "realm-network.identity", "prid-v1")).hexdigest()
    return f"prid:v1:{kind}:{digest}"


def verify(key_hex, signature_hex, message):
    fingerprint(key_hex)
    require(type(signature_hex) is str and len(signature_hex) == 128, "signature-invalid", 401)
    try:
        valid = verify_signature(bytes.fromhex(key_hex), message, bytes.fromhex(signature_hex))
    except ValueError:
        valid = False
    require(valid, "signature-invalid", 401)


def verify_lineage(lineage, now):
    exact(lineage, {"format", "passportId", "rootFingerprint", "events"})
    require(lineage["format"] == "realm-passport-lineage-v1", "lineage-format-invalid", 401)
    owner = passport_id(lineage["passportId"])
    events = lineage["events"]
    require(type(events) is list and 1 <= len(events) <= 256, "lineage-length-invalid", 401)
    head, previous_id, previous_time, revoked = None, None, -1, False
    for index, event in enumerate(events):
        exact(event, {"format", "passportId", "sequence", "type", "previousEventId", "previousKey", "nextKey", "occurredAt", "reason", "recovery", "eventId", "signatures"})
        require(not revoked and event["format"] == "realm-passport-event-v1" and event["passportId"] == owner
                and type(event["sequence"]) is int and event["sequence"] == index and event["previousEventId"] == previous_id,
                "lineage-link-invalid", 401)
        when = integer(event["occurredAt"])
        require(previous_time <= when <= now + 30000, "lineage-time-invalid", 401)
        require(type(event["reason"]) is str and 0 < len(event["reason"]) <= 1024, "lineage-reason-invalid")
        body = {k: v for k, v in event.items() if k not in ("eventId", "signatures")}
        require(event["eventId"] == content_id(body, "realm-network.passport-lineage", event["format"]), "lineage-id-invalid", 401)
        next_key = event["nextKey"]
        if next_key is not None:
            exact(next_key, {"publicKeyHex", "fingerprint", "activatedAt"})
            require(fingerprint(next_key["publicKeyHex"]) == next_key["fingerprint"] and next_key["activatedAt"] == when, "lineage-key-invalid", 401)
        roles = ["self"] if index == 0 else ["current"] if event["type"] == "revocation" else ["previous", "successor"]
        require(type(event["signatures"]) is list and len(event["signatures"]) == len(roles), "lineage-signature-count", 401)
        for signature, role in zip(event["signatures"], roles):
            exact(signature, {"role", "publicKeyHex", "fingerprint", "signatureHex"})
            require(signature["role"] == role and fingerprint(signature["publicKeyHex"]) == signature["fingerprint"], "lineage-signature-role", 401)
            verify(signature["publicKeyHex"], signature["signatureHex"], signing_bytes(body, "realm-network.passport-lineage.signature", event["format"]))
        signatures = event["signatures"]
        if index == 0:
            require(event["type"] == "genesis" and event["previousKey"] is None and next_key is not None and event["recovery"] is None, "genesis-invalid", 401)
            require(key_id(next_key["publicKeyHex"]) == owner and next_key["publicKeyHex"] == signatures[0]["publicKeyHex"]
                    and next_key["fingerprint"] == lineage["rootFingerprint"], "genesis-key-invalid", 401)
            head = next_key
        else:
            require(event["previousKey"] == head and signatures[0]["publicKeyHex"] == head["publicKeyHex"], "lineage-transition-invalid", 401)
            if event["type"] in ("rotation", "recovery"):
                require(next_key is not None and next_key["publicKeyHex"] == signatures[1]["publicKeyHex"]
                        and next_key["publicKeyHex"] != head["publicKeyHex"], "lineage-successor-invalid", 401)
                if event["type"] == "recovery":
                    recovery = exact(event["recovery"], {"method", "policyId", "evidenceIds"})
                    require(type(recovery["method"]) is str and 0 < len(recovery["method"]) <= 256 and type(recovery["evidenceIds"]) is list and len(recovery["evidenceIds"]) <= 128, "recovery-invalid")
                else:
                    require(event["recovery"] is None, "rotation-recovery-invalid")
                head = next_key
            else:
                require(event["type"] == "revocation" and next_key is None and event["recovery"] is None, "revocation-invalid", 401)
                revoked = True
        previous_id, previous_time = event["eventId"], when
    return {"passportId": owner, "headId": previous_id, "headKey": head, "revoked": revoked, "lineage": lineage}


def verify_passport_record(record, id_field, format_name):
    require(record.get("format") == format_name, "passport-record-format", 401)
    issuer = exact(record.get("issuer"), {"publicKeyHex", "fingerprint"})
    require(fingerprint(issuer["publicKeyHex"]) == issuer["fingerprint"], "issuer-key-invalid", 401)
    body = {k: v for k, v in record.items() if k not in (id_field, "signatureHex", "signatures")}
    require(record.get(id_field) == content_id(body, "realm-network.passport", format_name), "passport-record-id", 401)
    verify(issuer["publicKeyHex"], record.get("signatureHex"), signing_bytes(body, "realm-network.passport.signature", format_name))


def authenticate(envelope, network_id, now, allow_expired=False, ledger_id=None):
    exact(envelope, {"body", "authentication"})
    from .contracts import REQUEST_FORMAT_V2, digest_id
    version = envelope["body"].get("format") if type(envelope["body"]) is dict else None
    fields = {"format", "networkId", "requestId", "passportId", "identityHeadId", "issuedAt", "expiresAt", "action", "payload"}
    if version == REQUEST_FORMAT_V2:
        fields.add("ledgerId")
    body = exact(envelope["body"], fields)
    canonical_request(envelope)
    require(type(body["action"]) is str, "action-invalid")
    require(version in (REQUEST_FORMAT, REQUEST_FORMAT_V2) and body["networkId"] == network_id, "request-domain-invalid", 401)
    if version == REQUEST_FORMAT_V2:
        require(ledger_id is not None and digest_id(body["ledgerId"]) == ledger_id, "ledger-binding-invalid", 401)
    from .contracts import identifier
    identifier(body["requestId"])
    integer(body["issuedAt"]); integer(body["expiresAt"])
    require(body["issuedAt"] <= now + 30000 and body["issuedAt"] < body["expiresAt"] <= body["issuedAt"] + 300000 and (allow_expired or now < body["expiresAt"]), "request-expired", 401)
    auth = exact(envelope["authentication"], {"passportLineage", "signerPublicKeyHex", "signatureHex"}, {"deviceGrant"})
    identity = verify_lineage(auth["passportLineage"], now)
    require(identity["passportId"] == body["passportId"] and identity["headId"] == body["identityHeadId"], "identity-binding-invalid", 401)
    require(not identity["revoked"] or body["action"] == "identity.update", "identity-revoked", 401)
    grant = auth.get("deviceGrant")
    if grant is None:
        require(auth["signerPublicKeyHex"] == identity["headKey"]["publicKeyHex"], "current-key-required", 401)
    else:
        exact(grant, {"format", "passportId", "deviceId", "devicePublicKeyHex", "deviceFingerprint", "label", "scopes", "issuedAt", "expiresAt", "issuer", "grantId", "signatureHex"})
        verify_passport_record(grant, "grantId", "realm-device-grant-v1")
        require(grant["passportId"] == identity["passportId"] and grant["issuer"]["publicKeyHex"] == identity["headKey"]["publicKeyHex"], "grant-current-issuer-required", 401)
        require(grant["devicePublicKeyHex"] == auth["signerPublicKeyHex"] and key_id(grant["devicePublicKeyHex"], "device") == grant["deviceId"]
                and fingerprint(grant["devicePublicKeyHex"]) == grant["deviceFingerprint"], "grant-device-invalid", 401)
        integer(grant["issuedAt"])
        require(grant["issuedAt"] <= now and (grant["expiresAt"] is None or integer(grant["expiresAt"]) > max(now, grant["issuedAt"])), "grant-expired", 401)
        require(type(grant["label"]) is str and len(grant["label"]) <= 1024, "grant-label-invalid")
        scopes = grant["scopes"]
        require(type(scopes) is list and all(type(scope) is str for scope in scopes) and len(scopes) <= 128 and scopes == sorted(set(scopes)), "grant-scopes-invalid")
        from .resource_actions import resource_scope
        scope = resource_scope(body["action"]) or ("currency.read" if body["action"].startswith("wallet.") or body["action"] in ("compute.status", "compute.assignments", "compute.hosts", "hosting.status", "network.pricing.current") else "currency.spend" if body["action"] in ("transfer.prepare", "transfer.submit", "compute.submit", "compute.cancel", "compute.refund", "compute.reassign") else "currency.verify" if body["action"] == "compute.evidence" else "currency.host" if body["action"] in ("compute.heartbeat", "compute.result", "compute.accept", "compute.decline") or body["action"].startswith("hosting.") else "currency.compute")
        permitted = bool({"currency.host", "currency.verify"}.intersection(scopes)) if body["action"] in ("compute.proofCommit", "compute.proofReveal") else scope in scopes
        require(body["action"] not in {"identity.update", "network.pricing.update"} and permitted, "grant-purpose-denied", 403)
    verify(auth["signerPublicKeyHex"], auth["signatureHex"], signing_bytes(body, "particle-currency.request.signature", version))
    identity["grant"] = grant
    return body, identity


def signed_response(key, network_id, request_id, result, now, ledger_id=None, request_digest=None):
    from .contracts import RESPONSE_FORMAT_V2, digest_id
    version = RESPONSE_FORMAT_V2 if ledger_id is not None else RESPONSE_FORMAT
    body = {"format": version, "networkId": network_id, "requestId": request_id,
            "issuedAt": now, "expiresAt": now + 300000, "result": result}
    if ledger_id is not None:
        body["ledgerId"] = digest_id(ledger_id)
        body["requestDigest"] = digest_id(request_digest)
    return {"body": body, "signerPublicKeyHex": public_key_hex(key),
            "signatureHex": sign_hex(key, signing_bytes(body, "particle-currency.response.signature", version))}
