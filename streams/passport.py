# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
Who a relay session is: a Passport, shown by the device that holds its grant.

The Masterserver's sessions prove a *device* key, and any fresh key may have
one. The relay asks for more, with records the Passport already makes:

- the **Passport lineage** (``realm-passport-lineage-v1``): the Passport's
  keys from its first to its current one, each change signed. It gives the
  Passport id and its current key, and says whether it was revoked.
- a **device grant** (``realm-device-grant-v1``): the Passport's current key
  saying "this device key may act for me", with scopes and an expiry.

The session proves possession of the device key by signing the relay's challenge.
The verifier checks revocation in the presented lineage. The relay also checks
durably recorded device removals after proof and before admitting a session.

The checks are the settlement ledger's own (``settlement/identity.py``), which
match the browser's (``engine/network/realm/identity/RealmPassport.js``).

What this does **not** show: that two Passports are two people. A Passport
costs nothing to make. The daily limit per Passport therefore stands beside
one per client address and one in total, and the list of allowed hosts is
what keeps the relay from being worth abusing.
"""

from __future__ import annotations

from settlement.contracts import SettlementError, exact, integer, require
from settlement.identity import fingerprint, key_id, verify, verify_lineage, verify_passport_record

from .frames import PROTOCOL

GRANT_FIELDS = {"format", "passportId", "deviceId", "devicePublicKeyHex", "deviceFingerprint", "label", "scopes",
                "issuedAt", "expiresAt", "issuer", "grantId", "signatureHex"}


class PassportRefused(Exception):
    """The session did not show a Passport the relay accepts. ``code`` says why."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def verify_session_passport(lineage, grant, device_key_hex: str, required_scope: str, now_ms: int) -> str:
    """
    Check a session's Passport lineage and device grant against its device key.

    Returns the Passport id. Raises PassportRefused.
    """
    try:
        identity = verify_lineage(lineage, now_ms)
        require(not identity["revoked"], "passport-revoked", 401)
        exact(grant, GRANT_FIELDS)
        verify_passport_record(grant, "grantId", "realm-device-grant-v1")
        require(grant["passportId"] == identity["passportId"]
                and grant["issuer"]["publicKeyHex"] == identity["headKey"]["publicKeyHex"], "grant-current-issuer-required", 401)
        require(grant["devicePublicKeyHex"] == device_key_hex
                and key_id(grant["devicePublicKeyHex"], "device") == grant["deviceId"]
                and fingerprint(grant["devicePublicKeyHex"]) == grant["deviceFingerprint"], "grant-device-invalid", 401)
        integer(grant["issuedAt"])
        require(grant["issuedAt"] <= now_ms + 30_000
                and (grant["expiresAt"] is None or integer(grant["expiresAt"]) > max(now_ms, grant["issuedAt"])), "grant-expired", 401)
        scopes = grant["scopes"]
        require(type(scopes) is list and len(scopes) <= 128 and all(type(scope) is str for scope in scopes)
                and scopes == sorted(set(scopes)), "grant-scopes-invalid", 401)
        require(required_scope in scopes, "grant-scope-missing", 403)
        return identity["passportId"]
    except SettlementError as error:
        raise PassportRefused(error.code) from error
    except (KeyError, TypeError, ValueError, RecursionError) as error:
        raise PassportRefused("passport-proof-invalid") from error


def verified_device_removal(lineage, grant, record, scope, now_ms: int):
    """Only the Passport signer can publish a cutoff for one of its device IDs."""
    identity = verify_lineage(lineage, now_ms)
    exact(record, {"format", "passportId", "deviceId", "grantId", "revokedAt", "reason",
                   "issuer", "revocationId", "signatureHex"})
    verify_passport_record(record, "revocationId", "realm-device-revocation-v1")
    exact(grant, GRANT_FIELDS)
    verify_passport_record(grant, "grantId", "realm-device-grant-v1")
    issued = integer(grant["issuedAt"], maximum=now_ms + 30_000)
    removed = integer(record["revokedAt"], maximum=now_ms + 30_000)
    keys = {event["nextKey"]["publicKeyHex"] for event in lineage["events"] if event["nextKey"]}
    require(record["passportId"] == grant["passportId"] == identity["passportId"] and
            grant["issuer"]["publicKeyHex"] in keys and
            record["issuer"]["publicKeyHex"] in (grant["issuer"]["publicKeyHex"], identity["headKey"]["publicKeyHex"]),
            "revocation-owner-invalid", 403)
    require(record["grantId"] == grant["grantId"] and record["deviceId"] == grant["deviceId"]
            == key_id(grant["devicePublicKeyHex"], "device") and type(grant["scopes"]) is list
            and scope in grant["scopes"], "revocation-grant-mismatch")
    return record["passportId"], record["deviceId"], grant["issuer"]["fingerprint"], max(issued, removed)


def proof_message(node_id: str, challenge: bytes) -> bytes:
    """
    What the device key signs to prove itself to the relay.

    It names this protocol and this node, so a signature made for the relay
    is of no use on the Masterserver's other sockets, which sign a bare
    challenge, nor on another node.
    """
    return (PROTOCOL + "\0" + node_id + "\0").encode("utf-8") + challenge


def verify_proof(device_key_hex: str, signature_hex, node_id: str, challenge: bytes) -> bool:
    try:
        verify(device_key_hex, signature_hex, proof_message(node_id, challenge))
        return True
    except SettlementError:
        return False
