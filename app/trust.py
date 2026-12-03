# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Signed node manifests and short-lived admission grants for protocols v2/v3."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils as ec_utils

from .canonical import canonical_json_bytes
from .config import Config
from .session_crypto import verify_signature
from .verified_signature_cache import VerifiedSignatureCache


STATE_CHANNEL_LEASE_FORMAT = "particle-state-channel-lease/2"


def state_channel_client_id(key_hash: object, role: object) -> str | None:
    if not isinstance(key_hash, str) or len(key_hash) != 64 or role not in {"authority", "client"}:
        return None
    return f"{role}:{key_hash}"


def state_channel_client_matches(claims: dict, client_id: object) -> bool:
    """Match request identity to the key-derived identity in a signed lease."""
    claimed = claims.get("clientId")
    return (
        isinstance(claimed, str)
        and isinstance(client_id, str)
        and hmac.compare_digest(claimed.encode("utf-8"), client_id.encode("utf-8"))
    )


def _raw_signature(private_key, payload: bytes) -> bytes:
    der = private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    r, s = ec_utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _manifest_refresh_margin(ttl_seconds: int) -> int:
    """Keep manifests stable while retaining a bounded pre-expiry refresh window."""
    return min(60, max(1, ttl_seconds // 2))


class NodeTrust:
    def __init__(self, config: Config):
        self.instance_id = uuid.uuid4().hex
        self.config = config
        self.private_key = self._load_private_key()
        self.public_key_raw = self.private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        self.key_id = hashlib.sha256(self.public_key_raw).hexdigest()
        self._verified_signatures = VerifiedSignatureCache()
        self.started_at = int(time.time())
        if not self.config.signing_key_activates_at <= self.started_at <= self.config.signing_key_expires_at:
            raise RuntimeError("configured node signing key is outside its activation window")
        self._manifest: dict | None = None
        self._manifest_v3: dict | None = None

    def _load_private_key(self):
        pem = self.config.signing_key_pem.encode("utf-8") if self.config.signing_key_pem else b""
        if not pem and self.config.signing_key_file:
            pem = Path(self.config.signing_key_file).read_bytes()
        if pem:
            key = serialization.load_pem_private_key(pem, password=None)
            if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
                raise ValueError("PARTICLE signing key must be an unencrypted P-256 EC private key")
            return key
        if self.config.require_configured_signing_key:
            raise RuntimeError("production requires PARTICLE_SIGNING_KEY_PEM or PARTICLE_SIGNING_KEY_FILE")
        return ec.generate_private_key(ec.SECP256R1())

    def sign_object(self, payload: dict) -> dict:
        signature = _raw_signature(self.private_key, canonical_json_bytes(payload))
        return {"payload": payload, "keyId": self.key_id, "signatureHex": signature.hex()}

    def verify_signed_object(self, signed: dict, expected_key_raw: bytes | None = None) -> bool:
        if (
            not isinstance(signed, dict)
            or set(signed) != {"payload", "keyId", "signatureHex"}
            or not isinstance(signed.get("payload"), dict)
            or not isinstance(signed.get("keyId"), str)
            or signed.get("keyId") != hashlib.sha256(expected_key_raw or self.public_key_raw).hexdigest()
        ):
            return False
        try:
            signature = bytes.fromhex(signed.get("signatureHex", ""))
        except (TypeError, ValueError):
            return False
        key = expected_key_raw or self.public_key_raw
        return len(signature) == 64 and self._verified_signatures.verify(
            key, canonical_json_bytes(signed["payload"]), signature, verify_signature,
        )

    def signature_cache_metrics(self):
        return self._verified_signatures.metrics()

    def manifest(self, now: int | None = None) -> dict:
        issued_at = int(time.time() if now is None else now)
        if now is None and self._manifest is not None:
            expires_at = self._manifest["payload"]["expiresAt"]
            if issued_at < expires_at - _manifest_refresh_margin(self.config.manifest_ttl_seconds):
                return self._manifest
        protocols = ["particle-discovery/1"]
        endpoints = {
            "http": self.config.public_base_url.rstrip("/"),
            "websocketV1": self.config.public_v1_ws_url,
        }
        if self.config.advertise_v2:
            protocols.extend(["particle-session/2", "particle-route/2", "particle-signal/2"])
            endpoints["websocketV2"] = self.config.public_ws_url
        if self.config.advertise_v3:
            protocols.extend(["particle-session/3", "particle-rendezvous/3"])
            if self.config.v3_atlas_enabled:
                protocols.append("particle-atlas/3")
            endpoints["websocketV3"] = self.config.public_v3_ws_url
            endpoints["manifestV3"] = f"{self.config.public_base_url.rstrip('/')}/v3/manifest"
            endpoints["admissionV3"] = f"{self.config.public_base_url.rstrip('/')}/v3/admission"
            if self.config.state_sse_enabled:
                protocols.append("particle-state-channel/1")
                endpoints["stateChannelSseV1"] = self.config.public_state_sse_url.rstrip("/")
                endpoints["stateChannelLeaseV3"] = f"{self.config.public_base_url.rstrip('/')}/v3/state-channels/lease"
            if self.config.v3_atlas_enabled:
                endpoints["atlasV3"] = f"{self.config.public_base_url.rstrip('/')}/v3/atlas"
        if self.config.node_mesh_enabled:
            protocols.append("particle-node/1")
            endpoints["nodeMesh"] = self.config.public_node_ws_url
        payload = {
            "format": "particle-node-manifest/2",
            "nodeId": self.config.node_id,
            "networkRootId": self.config.network_root_id,
            "networkRootVersion": self.config.network_root_version,
            "networkRootRollbackVersion": self.config.network_root_rollback_version,
            "protocols": protocols,
            "endpoints": endpoints,
            "signingPublicKeyHex": self.public_key_raw.hex(),
            "signingKeyId": self.key_id,
            "signingKeyValidity": {
                "activatesAt": self.config.signing_key_activates_at,
                "expiresAt": self.config.signing_key_expires_at,
            },
            "issuedAt": issued_at,
            "expiresAt": issued_at + self.config.manifest_ttl_seconds,
        }
        signed = self.sign_object(payload)
        if now is None:
            self._manifest = signed
        return signed

    def manifest_v3(self, now: int | None = None) -> dict:
        """Return the additive V3 advertisement; callers gate it with advertise_v3."""
        issued_at = int(time.time() if now is None else now)
        if now is None and self._manifest_v3 is not None:
            refresh_margin = _manifest_refresh_margin(self.config.manifest_ttl_seconds)
            if issued_at < self._manifest_v3["payload"]["expiresAt"] - refresh_margin:
                return self._manifest_v3
        protocols = ["particle-session/3", "particle-rendezvous/3"]
        endpoints = {
            "http": self.config.public_base_url.rstrip("/"),
            "websocketV3": self.config.public_v3_ws_url,
            "admissionV3": f"{self.config.public_base_url.rstrip('/')}/v3/admission",
            "turnV3": f"{self.config.public_base_url.rstrip('/')}/v3/turn",
        }
        if self.config.state_sse_enabled:
            protocols.append("particle-state-channel/1")
            endpoints["stateChannelSseV1"] = self.config.public_state_sse_url.rstrip("/")
            endpoints["stateChannelLeaseV3"] = f"{self.config.public_base_url.rstrip('/')}/v3/state-channels/lease"
        if self.config.v3_atlas_enabled:
            protocols.append("particle-atlas/3")
            endpoints["atlasV3"] = f"{self.config.public_base_url.rstrip('/')}/v3/atlas"
        game_capability = {}
        if self.config.game_service_enabled:
            issuer = self.config.game_issuer_node_id or self.config.node_id
            pin = self.key_id if issuer == self.config.node_id else next(
                (node["serverKeyPin"] for node in json.loads(self.config.trusted_nodes_json) if node.get("nodeId") == issuer), None)
            if not isinstance(pin, str) or len(pin) != 64:
                raise ValueError("game issuer must be an explicitly pinned node")
            game_capability = {"gameSessionVersion": 1, "gameSessionEndpoint": "/v3/games",
                               "gameIssuerNodeId": issuer, "gameIssuerKeyPin": pin.lower(),
                               "gameMembershipEpoch": self.config.node_mesh_membership_epoch}
        relay_authority = None
        if self.config.state_sse_enabled and self.config.node_mesh_enabled and self.config.state_sse_relay_authority_node_id:
            issuer = self.config.state_sse_relay_authority_node_id
            pin = self.key_id if issuer == self.config.node_id else next(
                (node.get("serverKeyPin") for node in json.loads(self.config.trusted_nodes_json) if node.get("nodeId") == issuer), None)
            if not isinstance(pin, str) or len(pin) != 64:
                raise ValueError("State Channel relay authority must be an explicitly pinned node")
            relay_authority = {"nodeId": issuer, "keyId": pin.lower(), "membershipEpoch": self.config.node_mesh_membership_epoch}
        payload = {
            "format": "particle-node-manifest/3",
            "nodeId": self.config.node_id,
            "nodeInstanceId": self.instance_id,
            "networkRootId": self.config.network_root_id,
            "networkRootVersion": self.config.network_root_version,
            "networkRootRollbackVersion": self.config.network_root_rollback_version,
            "protocols": protocols,
            "endpoints": endpoints,
            "capabilities": {
                "opaqueRendezvous": True,
                **game_capability,
                "discoveryResponseCorrelationVersion": 1 if self.config.advertise_v3 else 0,
                **({"discoveryExactLocalSessionVersion": 1} if self.config.advertise_v3 else {}),
                "boundedAtlas": self.config.v3_atlas_enabled,
                "atlasMeshPropagation": self.config.v3_atlas_mesh_enabled and self.config.node_mesh_enabled,
                "stateless": True,
                "persistentRealmState": False,
                "fallbackProtocols": ["particle-session/2", "particle-session/1"],
                "downgradePolicy": "fail-closed-after-v3-advertisement",
                "stateChannelsSse": self.config.state_sse_enabled,
                "stateChannelMessageVersions": [2, 1] if self.config.state_sse_enabled else [],
                "stateChannelResumeVersion": 1 if self.config.state_sse_enabled else 0,
                "stateChannelFederationVersion": 1 if relay_authority else 0,
                "stateChannelOwnerActivationVersion": 1 if relay_authority else 0,
                "stateChannelPublicationBatchVersion": 1 if relay_authority else 0,
                "stateChannelRelayAuthority": relay_authority,
                "v3NodeFederation": bool(self.config.node_mesh_enabled and self.config.advertise_v3),
            },
            "limits": {
                "maxFrameBytes": self.config.max_frame_bytes,
                "maxRoutesPerSession": self.config.max_routes_per_session,
                "maxFanout": self.config.max_fanout,
                "outboundQueueFrames": self.config.outbound_queue_frames,
                "outboundQueueBytes": self.config.outbound_queue_bytes,
                "atlasMaxTtlSeconds": self.config.v3_atlas_max_ttl_seconds if self.config.v3_atlas_enabled else 0,
                "atlasMaxPayloadBytes": self.config.v3_max_atlas_payload_bytes if self.config.v3_atlas_enabled else 0,
                "stateChannelMaxMessageBytes": self.config.state_sse_max_message_bytes if self.config.state_sse_enabled else 0,
                "stateChannelLeaseSeconds": self.config.state_sse_lease_ttl_seconds if self.config.state_sse_enabled else 0,
            },
            "signingPublicKeyHex": self.public_key_raw.hex(),
            "signingKeyId": self.key_id,
            "signingKeyValidity": {
                "activatesAt": self.config.signing_key_activates_at,
                "expiresAt": self.config.signing_key_expires_at,
            },
            "issuedAt": issued_at,
            "expiresAt": issued_at + self.config.manifest_ttl_seconds,
        }
        signed = self.sign_object(payload)
        if now is None:
            self._manifest_v3 = signed
        return signed

    def manifest_hash(self, manifest: dict | None = None) -> str:
        return hashlib.sha256(canonical_json_bytes(manifest or self.manifest())).hexdigest()

    def issue_admission(self, public_key_hex: str, nonce: str, now: int | None = None) -> dict:
        issued_at = int(time.time() if now is None else now)
        claims = {
            "format": "particle-admission/2",
            "issuer": self.config.node_id,
            "keyHash": hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest(),
            "nonceHash": hashlib.sha256(nonce.encode("utf-8")).hexdigest(),
            "protocol": "particle-session/2",
            "issuedAt": issued_at,
            "expiresAt": issued_at + self.config.admission_ttl_seconds,
        }
        return self.sign_object(claims)

    def verify_admission(self, grant: dict, public_key_hex: str, now: int | None = None) -> bool:
        if not self.verify_signed_object(grant):
            return False
        claims = grant["payload"]
        if set(claims) != {"format", "issuer", "keyHash", "nonceHash", "protocol", "issuedAt", "expiresAt"}:
            return False
        current = int(time.time() if now is None else now)
        try:
            key_hash = hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()
        except (TypeError, ValueError):
            return False
        return (
            claims.get("format") == "particle-admission/2"
            and claims.get("issuer") == self.config.node_id
            and claims.get("protocol") == "particle-session/2"
            and hmac.compare_digest(str(claims.get("keyHash", "")), key_hash)
            and isinstance(claims.get("nonceHash"), str) and len(claims["nonceHash"]) == 64
            and isinstance(claims.get("issuedAt"), int) and not isinstance(claims.get("issuedAt"), bool)
            and isinstance(claims.get("expiresAt"), int) and not isinstance(claims.get("expiresAt"), bool)
            and claims["issuedAt"] <= current <= claims["expiresAt"]
        )

    def issue_admission_v3(
        self,
        public_key_hex: str,
        nonce: str,
        requested_capabilities: list[str],
        now: int | None = None,
    ) -> dict:
        issued_at = int(time.time() if now is None else now)
        allowed = {"opaque-rendezvous"}
        if self.config.v3_atlas_enabled:
            allowed.update({"atlas-publish", "atlas-query"})
        if self.config.state_sse_enabled:
            allowed.add("state-channel-sse")
        capabilities = sorted(set(requested_capabilities).intersection(allowed))
        claims = {
            "format": "particle-admission/3",
            "issuer": self.config.node_id,
            "keyHash": hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest(),
            "nonceHash": hashlib.sha256(nonce.encode("utf-8")).hexdigest(),
            "protocol": "particle-session/3",
            "capabilities": capabilities,
            "issuedAt": issued_at,
            "expiresAt": issued_at + self.config.admission_ttl_seconds,
        }
        return self.sign_object(claims)

    def verify_admission_v3(
        self,
        grant: dict,
        public_key_hex: str,
        required_capability: str | None = None,
        now: int | None = None,
    ) -> bool:
        if not self.verify_signed_object(grant):
            return False
        claims = grant["payload"]
        if set(claims) != {
            "format", "issuer", "keyHash", "nonceHash", "protocol", "capabilities", "issuedAt", "expiresAt",
        }:
            return False
        current = int(time.time() if now is None else now)
        try:
            key_hash = hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()
        except (TypeError, ValueError):
            return False
        capabilities = claims.get("capabilities")
        return (
            claims.get("format") == "particle-admission/3"
            and claims.get("issuer") == self.config.node_id
            and claims.get("protocol") == "particle-session/3"
            and hmac.compare_digest(str(claims.get("keyHash", "")), key_hash)
            and isinstance(claims.get("nonceHash"), str) and len(claims["nonceHash"]) == 64
            and isinstance(capabilities, list) and all(isinstance(item, str) for item in capabilities)
            and (required_capability is None or required_capability in capabilities)
            and isinstance(claims.get("issuedAt"), int) and not isinstance(claims.get("issuedAt"), bool)
            and isinstance(claims.get("expiresAt"), int) and not isinstance(claims.get("expiresAt"), bool)
            and claims["issuedAt"] <= current <= claims["expiresAt"]
        )

    def issue_state_channel_lease(
        self,
        public_key_hex: str,
        route_tag: str,
        channel_id: str,
        role: str,
        now: int | None = None,
    ) -> dict:
        issued_at = int(time.time() if now is None else now)
        key_hash = hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()
        claims = {
            "format": STATE_CHANNEL_LEASE_FORMAT,
            "issuer": self.config.node_id,
            "keyHash": key_hash,
            "clientId": state_channel_client_id(key_hash, role),
            "routeTag": route_tag,
            "channelId": channel_id,
            "role": role,
            "issuedAt": issued_at,
            "expiresAt": issued_at + self.config.state_sse_lease_ttl_seconds,
        }
        return self.sign_object(claims)

    def verify_state_channel_lease(
        self,
        lease: dict,
        *,
        route_tag: str | None = None,
        channel_id: str | None = None,
        required_role: str | None = None,
        now: int | None = None,
    ) -> bool:
        if not self.config.state_sse_enabled or not self.verify_signed_object(lease):
            return False
        claims = lease["payload"]
        if set(claims) != {
            "format", "issuer", "keyHash", "clientId", "routeTag", "channelId", "role", "issuedAt", "expiresAt",
        }:
            return False
        current = int(time.time() if now is None else now)
        role = claims.get("role")
        return (
            claims.get("format") == STATE_CHANNEL_LEASE_FORMAT
            and claims.get("issuer") == self.config.node_id
            and isinstance(claims.get("keyHash"), str) and len(claims["keyHash"]) == 64
            and state_channel_client_matches(claims, state_channel_client_id(claims["keyHash"], role))
            and isinstance(claims.get("routeTag"), str) and len(claims["routeTag"]) == 64
            and isinstance(claims.get("channelId"), str) and 1 <= len(claims["channelId"]) <= 128
            and role in {"authority", "client"}
            and (route_tag is None or hmac.compare_digest(claims["routeTag"], route_tag))
            and (channel_id is None or hmac.compare_digest(claims["channelId"], channel_id))
            and (required_role is None or role == required_role)
            and isinstance(claims.get("issuedAt"), int) and not isinstance(claims.get("issuedAt"), bool)
            and isinstance(claims.get("expiresAt"), int) and not isinstance(claims.get("expiresAt"), bool)
            and claims["issuedAt"] <= current <= claims["expiresAt"]
        )


def parse_signed_manifest(value: dict, expected_pin: str) -> tuple[bool, dict | None]:
    """Verify a foreign manifest against an explicit SHA-256 public-key pin."""
    try:
        if set(value) != {"payload", "keyId", "signatureHex"}:
            return False, None
        payload = value["payload"]
        if set(payload) != {
            "format", "nodeId", "networkRootId", "networkRootVersion", "networkRootRollbackVersion",
            "protocols", "endpoints", "signingPublicKeyHex", "signingKeyId", "signingKeyValidity",
            "issuedAt", "expiresAt",
        }:
            return False, None
        raw_key = bytes.fromhex(payload["signingPublicKeyHex"])
        signature = bytes.fromhex(value["signatureHex"])
        pin = hashlib.sha256(raw_key).hexdigest()
        key_validity = payload["signingKeyValidity"]
        activates_at = key_validity["activatesAt"]
        expires_at = key_validity["expiresAt"]
    except (KeyError, TypeError, ValueError):
        return False, None
    now = int(time.time())
    valid = (
        hmac.compare_digest(pin, expected_pin.lower())
        and value.get("keyId") == pin
        and payload.get("signingKeyId") == pin
        and payload.get("format") == "particle-node-manifest/2"
        and isinstance(activates_at, int)
        and not isinstance(activates_at, bool)
        and isinstance(expires_at, int)
        and not isinstance(expires_at, bool)
        and activates_at <= now <= expires_at
        and verify_signature(raw_key, canonical_json_bytes(payload), signature)
    )
    return valid, payload if valid else None
