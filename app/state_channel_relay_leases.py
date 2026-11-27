# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Durable single-issuer relay leases; never an application authority election."""

from __future__ import annotations

import hashlib
import json
import math
import time

from .canonical import canonical_json_bytes
from .session_crypto import verify_signature
from .state_channel_authority import AuthorityProofError, StateChannelAuthorityPolicy, _key, _verify


OWNER_FORMAT = "particle-state-channel-owner-lease/1"
# Covers the protocol's maximum 120-second lease plus any historically allowed
# integer skew (4 * skew < lease, hence at most 29 seconds), rounded upward.
# A cold issuer cannot distinguish first install from lost durable lease state.
STARTUP_QUIET_SECONDS = 150


class RelayLeaseError(ValueError):
    def __init__(self, code: str, status: int = 409, *, retry_after_seconds=None):
        super().__init__(code)
        self.code = code
        self.status = status
        self.retry_after_seconds = retry_after_seconds if type(retry_after_seconds) is int and 0 < retry_after_seconds <= STARTUP_QUIET_SECONDS else None


def require(value, code: str, status: int = 409):
    if not value:
        raise RelayLeaseError(code, status)


class RelayLeaseAuthority:
    """One configured common issuer serializes ownership in the capped registry DB."""

    def __init__(self, registry, config, trust, *, monotonic_clock=time.monotonic):
        require(registry is not None and config.state_sse_relay_authority_node_id == config.node_id,
                "relay-lease-authority-unavailable", 503)
        self.registry, self.config, self.trust = registry, config, trust
        self.policy = StateChannelAuthorityPolicy(config)
        require(bool(self.policy.issuers), "relay-authority-issuers-unconfigured", 503)
        peers = json.loads(config.trusted_nodes_json)
        self.allowed_owners = {config.node_id, *(node["nodeId"] for node in peers)}
        self.skew_ms = int(config.state_sse_relay_clock_skew_seconds * 1000)
        self.lease_ms = int(config.state_sse_relay_lease_seconds * 1000)
        self._monotonic_clock = monotonic_clock
        self._wall_anchor = registry.clock()
        self._mono_anchor = self._monotonic_clock()
        self._startup_ready_at = self._mono_anchor + STARTUP_QUIET_SECONDS
        with registry.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS state_channel_relay_leases (
                network_root_id TEXT NOT NULL, route_tag TEXT NOT NULL, channel_id TEXT NOT NULL,
                realm_id TEXT NOT NULL, holder_hash TEXT NOT NULL, owner_node_id TEXT NOT NULL,
                epoch INTEGER NOT NULL CHECK(epoch > 0), authority_fence INTEGER NOT NULL,
                lease_id TEXT NOT NULL, expires_at INTEGER NOT NULL, issued_at INTEGER NOT NULL,
                grant_json TEXT NOT NULL, PRIMARY KEY(network_root_id, route_tag, channel_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS state_channel_relay_claims (
                request_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, grant_json TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS state_channel_relay_claim_expiry ON state_channel_relay_claims(expires_at)")

    def _now(self):
        now = self.registry.clock()
        elapsed = (self._monotonic_clock() - self._mono_anchor) * 1000
        require(abs(now - self._wall_anchor - elapsed) <= max(self.skew_ms, 100), "relay-authority-clock-unstable", 503)
        return now

    @property
    def clock_stable(self) -> bool:
        """Read the existing clock guard without modifying anchors or leases."""
        try:
            self._now()
            return True
        except RelayLeaseError:
            return False

    @property
    def startup_remaining_seconds(self) -> int:
        """Bounded readiness/retry hint; wall-clock jumps cannot shorten it."""
        return min(STARTUP_QUIET_SECONDS, max(0, math.ceil(self._startup_ready_at - self._monotonic_clock())))

    def claim(self, body: dict) -> dict:
        require(isinstance(body, dict) and set(body) == {"authorityProof", "request", "signatureHex"}, "relay-claim-fields-invalid", 400)
        request = body["request"]
        expected = {"format", "publicKeyHex", "routeTag", "channelId", "role", "nonce", "issuedAt", "authorityProofHash", "ownerNodeId", "ownerInstanceId"}
        require(isinstance(request, dict) and set(request) == expected, "relay-claim-request-invalid", 400)
        require(request["format"] == "particle-state-channel-lease-request/1" and request["role"] == "authority", "relay-claim-role-invalid", 403)
        require(isinstance(request["routeTag"], str) and len(request["routeTag"]) == 64
                and all(char in "0123456789abcdef" for char in request["routeTag"]), "relay-route-invalid", 400)
        require(isinstance(request["channelId"], str) and 1 <= len(request["channelId"]) <= 128, "relay-channel-invalid", 400)
        require(isinstance(request["ownerNodeId"], str) and request["ownerNodeId"] in self.allowed_owners, "relay-owner-not-approved", 403)
        require(isinstance(request["ownerInstanceId"], str) and len(request["ownerInstanceId"]) == 32
                and all(char in "0123456789abcdef" for char in request["ownerInstanceId"]), "relay-owner-instance-invalid", 400)
        now = self._now()
        require(type(request["issuedAt"]) is int and abs(now // 1000 - request["issuedAt"]) <= 30,
                "relay-claim-stale", 401)
        require(isinstance(request["nonce"], str) and 16 <= len(request["nonce"]) <= 128, "relay-claim-nonce-invalid", 400)
        try:
            subject = _key(request["publicKeyHex"])
            authority = self.policy.verify(body["authorityProof"], request["routeTag"], request["channelId"], request["publicKeyHex"], now_ms=now)
        except AuthorityProofError as exc:
            raise RelayLeaseError(str(exc), 403) from exc
        require(request["authorityProofHash"] == authority.proof_hash, "relay-proof-hash-mismatch", 401)
        require(_verify(subject, canonical_json_bytes(request), body["signatureHex"]), "relay-claim-browser-signature-invalid", 401)
        request_hash = hashlib.sha256(canonical_json_bytes(request)).hexdigest()
        scope = (self.config.network_root_id, request["routeTag"], request["channelId"])
        holder_hash = hashlib.sha256(subject).hexdigest()
        with self.registry.transaction() as db:
            db.execute("DELETE FROM state_channel_relay_claims WHERE expires_at <= ?", (now,))
            previous_claim = db.execute("SELECT grant_json FROM state_channel_relay_claims WHERE request_hash=?", (request_hash,)).fetchone()
            if previous_claim:
                return json.loads(previous_claim["grant_json"])
            # No new signed time window, including a same-owner renewal, may
            # escape after restart until every possible prior grant has aged
            # out in real monotonic time. Wall expiry and an empty DB cannot
            # prove this when the clock advanced or durable rows were lost.
            remaining = self.startup_remaining_seconds
            if remaining:
                raise RelayLeaseError("relay-authority-startup-quarantine", 503, retry_after_seconds=remaining)
            previous = db.execute("SELECT * FROM state_channel_relay_leases WHERE network_root_id=? AND route_tag=? AND channel_id=?", scope).fetchone()
            epoch = 1
            if previous:
                require(now + self.skew_ms >= previous["issued_at"], "relay-authority-clock-regressed", 503)
                require(previous["realm_id"] == authority.realm_id, "relay-channel-realm-conflict", 403)
                require(authority.fencing_token >= previous["authority_fence"], "relay-authority-fence-stale", 403)
                require(authority.fencing_token != previous["authority_fence"] or authority.lease_id == previous["lease_id"],
                        "relay-authority-fence-conflict", 403)
                same = (previous["owner_node_id"] == request["ownerNodeId"] and previous["holder_hash"] == holder_hash
                        and json.loads(previous["grant_json"])["grant"]["payload"].get("ownerInstanceId") == request["ownerInstanceId"]
                        and previous["lease_id"] == authority.lease_id and previous["authority_fence"] == authority.fencing_token)
                require(same or now >= previous["expires_at"] + self.skew_ms, "relay-owner-lease-still-active", 409)
                epoch = previous["epoch"] + (0 if same else 1)
            else:
                count = db.execute("SELECT count(*) FROM state_channel_relay_leases").fetchone()[0]
                require(count < self.config.state_sse_max_channels, "relay-owner-capacity", 503)
            require(db.execute("SELECT count(*) FROM state_channel_relay_claims").fetchone()[0] < 8192, "relay-claim-capacity", 503)
            not_before = now - self.skew_ms
            expires = min(not_before + self.lease_ms, authority.expires_at_ms)
            require(expires > now + 2 * self.skew_ms, "relay-authority-lease-too-short", 409)
            grant = {
                "format": OWNER_FORMAT, "issuer": self.config.node_id,
                "networkRootId": self.config.network_root_id, "networkRootVersion": self.config.network_root_version,
                "networkRootRollbackVersion": self.config.network_root_rollback_version,
                "membershipEpoch": self.config.node_mesh_membership_epoch,
                "routeTag": request["routeTag"], "channelId": request["channelId"], "realmId": authority.realm_id,
                "leaseId": authority.lease_id, "holderPublicKeyHex": subject.hex(),
                "authorityFencingToken": authority.fencing_token, "ownerNodeId": request["ownerNodeId"],
                "ownerInstanceId": request["ownerInstanceId"],
                "transportEpoch": epoch, "notBefore": not_before, "expiresAt": expires,
            }
            result = {"grant": self.trust.sign_object(grant), "signingPublicKeyHex": self.trust.public_key_raw.hex()}
            encoded = canonical_json_bytes(result).decode("utf-8")
            db.execute("""INSERT INTO state_channel_relay_leases VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(network_root_id,route_tag,channel_id) DO UPDATE SET
                realm_id=excluded.realm_id,holder_hash=excluded.holder_hash,owner_node_id=excluded.owner_node_id,
                epoch=excluded.epoch,authority_fence=excluded.authority_fence,lease_id=excluded.lease_id,
                expires_at=excluded.expires_at,issued_at=excluded.issued_at,grant_json=excluded.grant_json""",
                (*scope, authority.realm_id, holder_hash, request["ownerNodeId"], epoch, authority.fencing_token, authority.lease_id, expires, now, encoded))
            db.execute("INSERT INTO state_channel_relay_claims VALUES(?,?,?)", (request_hash, now + 60_000, encoded))
            return result

    def lookup(self, route_tag: str, channel_id: str) -> dict | None:
        require(isinstance(route_tag, str) and len(route_tag) == 64 and isinstance(channel_id, str) and 1 <= len(channel_id) <= 128,
                "relay-owner-scope-invalid", 400)
        now = self._now()
        with self.registry.lock:
            row = self.registry.db.execute("SELECT grant_json, expires_at FROM state_channel_relay_leases WHERE network_root_id=? AND route_tag=? AND channel_id=?",
                                           (self.config.network_root_id, route_tag, channel_id)).fetchone()
            return json.loads(row["grant_json"]) if row and row["expires_at"] > now + self.skew_ms else None

    def check(self, route_tag: str, channel_id: str) -> dict:
        """Correlated owner activation sample; never renew or extend a grant."""
        now = self._now()
        return {"ownerGrant": self.lookup(route_tag, channel_id), "issuerNow": now,
                "clockSkewMs": self.skew_ms}


def verify_owner_grant(wrapper, mesh, route_tag: str, channel_id: str, *, writable: bool = False, now_ms=None) -> dict:
    config = mesh.config
    authority_id = config.state_sse_relay_authority_node_id
    require(bool(authority_id), "relay-lease-authority-unconfigured", 503)
    require(isinstance(wrapper, dict) and set(wrapper) == {"grant", "signingPublicKeyHex"}, "relay-owner-grant-invalid", 401)
    signed = wrapper["grant"]
    try:
        key = _key(wrapper["signingPublicKeyHex"])
        trusted = mesh.trusted.get(authority_id)
        expected = mesh.trust.key_id if authority_id == config.node_id else trusted.server_key_pin if trusted else None
        require(expected is not None and hashlib.sha256(key).hexdigest() == expected and mesh.trust.verify_signed_object(signed, key),
                "relay-owner-grant-signature-invalid", 401)
        payload = signed["payload"]
        fields = {"format", "issuer", "networkRootId", "networkRootVersion", "networkRootRollbackVersion", "membershipEpoch", "routeTag", "channelId", "realmId", "leaseId", "holderPublicKeyHex", "authorityFencingToken", "ownerNodeId", "ownerInstanceId", "transportEpoch", "notBefore", "expiresAt"}
        require(set(payload) == fields and payload["format"] == OWNER_FORMAT and payload["issuer"] == authority_id,
                "relay-owner-grant-fields-invalid", 401)
        require(mesh.v3._context_matches(payload) and payload["routeTag"] == route_tag and payload["channelId"] == channel_id,
                "relay-owner-grant-scope-invalid", 401)
        require(payload["ownerNodeId"] == config.node_id or payload["ownerNodeId"] in mesh.trusted, "relay-owner-not-approved", 403)
        require(isinstance(payload["ownerInstanceId"], str) and len(payload["ownerInstanceId"]) == 32
                and all(char in "0123456789abcdef" for char in payload["ownerInstanceId"]), "relay-owner-instance-invalid", 401)
        require(all(type(payload[field]) is int and payload[field] >= 0 for field in ("transportEpoch", "authorityFencingToken", "notBefore", "expiresAt")), "relay-owner-grant-time-invalid", 401)
        require(payload["transportEpoch"] > 0 and payload["authorityFencingToken"] > 0 and 0 < payload["expiresAt"] - payload["notBefore"] <= config.state_sse_relay_lease_seconds * 1000,
                "relay-owner-grant-window-invalid", 401)
        _key(payload["holderPublicKeyHex"])
        now = time.time_ns() // 1_000_000 if now_ms is None else now_ms
        margin = int(config.state_sse_relay_clock_skew_seconds * 1000)
        require(payload["notBefore"] - margin <= now < payload["expiresAt"] - margin, "relay-owner-grant-expired", 401)
        if writable:
            require(payload["ownerNodeId"] == config.node_id and payload["ownerInstanceId"] == mesh.trust.instance_id
                    and now >= payload["notBefore"] + margin,
                    "relay-owner-not-writable", 503)
        return payload
    except (KeyError, TypeError, AuthorityProofError) as exc:
        raise RelayLeaseError("relay-owner-grant-invalid", 401) from exc
