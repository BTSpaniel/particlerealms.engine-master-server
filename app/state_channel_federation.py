# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Route-scoped SSE relay over the authenticated node mesh, with one fenced writer."""

from __future__ import annotations

import hashlib
import time
import uuid

from .canonical import canonical_json_bytes
from .state_channel_authority import AuthorityProofError, verify_publication
from .state_channel_relay_leases import RelayLeaseAuthority, RelayLeaseError, require, verify_owner_grant
from .strict_json import StrictJsonError, loads_strict


class StateChannelFederation:
    def __init__(self, mesh, broker):
        self.mesh, self.broker = mesh, broker
        self.config = mesh.config
        self.enabled = bool(self.config.state_sse_enabled and self.config.node_mesh_enabled
                            and self.config.state_sse_relay_authority_node_id)
        self.authority = None
        self.streams = {}
        self._owner_activations = {}
        self._next_wall_expiry_ms = float("inf")
        self._next_monotonic_expiry = float("inf")
        self._monotonic = time.monotonic
        self._wall_anchor = time.time_ns() // 1_000_000
        self._mono_anchor = time.monotonic()

    def start(self, registry=None, *, monotonic_clock=time.monotonic):
        if not self.enabled:
            return
        if self.config.state_sse_relay_authority_node_id == self.config.node_id:
            self.authority = RelayLeaseAuthority(registry, self.config, self.mesh.trust, monotonic_clock=monotonic_clock)
        self.mesh.rpc.handler = self._rpc

    def _now(self):
        now = time.time_ns() // 1_000_000
        elapsed = (time.monotonic() - self._mono_anchor) * 1000
        require(abs(now - self._wall_anchor - elapsed) <= max(100, self.config.state_sse_relay_clock_skew_seconds * 1000),
                "state-relay-clock-unstable", 503)
        return now

    @property
    def clock_stable(self) -> bool:
        """Use the request clock guard for readiness without resetting it."""
        try:
            self._now()
            return True
        except RelayLeaseError:
            return False

    async def lease_owner(self, body):
        request = body["request"]
        common = self.config.state_sse_relay_authority_node_id
        if request["role"] == "authority":
            require("authorityProof" in body, "state-authority-proof-required", 403)
            owner = await self.mesh.rpc.call(common, "owner.claim", {
                "authorityProof": body["authorityProof"], "request": request, "signatureHex": body["signatureHex"],
            })
        else:
            owner = await self.mesh.rpc.call(common, "owner.lookup", {"routeTag": request["routeTag"], "channelId": request["channelId"]})
        require(owner is not None, "state-channel-owner-unavailable", 503)
        verify_owner_grant(owner, self.mesh, request["routeTag"], request["channelId"], now_ms=self._now())
        return owner

    async def call(self, operation, lease, owner, **values):
        claims = lease["payload"]
        grant = verify_owner_grant(owner, self.mesh, claims["routeTag"], claims["channelId"], now_ms=self._now())
        if operation == "publish.batch":
            require(grant["ownerNodeId"] == self.config.node_id, "state-publication-batch-local-only", 403)
        return await self.mesh.rpc.call(grant["ownerNodeId"], operation, {
            "lease": lease, "edgePublicKeyHex": self.mesh.trust.public_key_raw.hex(), "ownerGrant": owner, **values,
        })

    def _activation(self, owner):
        grant = owner["grant"]["payload"]
        scope = (grant["routeTag"], grant["channelId"])
        fingerprint = hashlib.sha256(canonical_json_bytes(owner)).digest()
        cached = self._owner_activations.get(scope)
        if cached and cached[0] == fingerprint and self._monotonic() < cached[1]:
            return cached[1]
        return None

    async def _activate_owner(self, owner, grant):
        if self._activation(owner) is not None:
            return
        # Start before sending: request/response delay must consume, never extend,
        # the issuer's remaining validity. A cached browser grant alone cannot
        # establish a writable owner, even when its wall clock starts slow.
        started = self._monotonic()
        try:
            result = await self.mesh.rpc.call(self.config.state_sse_relay_authority_node_id, "owner.check",
                                              {"routeTag": grant["routeTag"], "channelId": grant["channelId"]})
        except RelayLeaseError as exc:
            if exc.code == "state-relay-operation-invalid":
                raise RelayLeaseError("relay-owner-activation-unsupported", 503) from exc
            raise
        require(isinstance(result, dict) and set(result) == {"ownerGrant", "issuerNow", "clockSkewMs"}
                and type(result["issuerNow"]) is int and type(result["clockSkewMs"]) is int
                and 1000 <= result["clockSkewMs"] <= 29000,
                "relay-owner-activation-invalid", 503)
        issuer_now, issuer_skew = result["issuerNow"], result["clockSkewMs"]
        margin = max(issuer_skew, self.config.state_sse_relay_clock_skew_seconds * 1000)
        current = grant
        superseded = result["ownerGrant"] != owner
        if superseded:
            try:
                current = verify_owner_grant(result["ownerGrant"], self.mesh, grant["routeTag"], grant["channelId"],
                                             writable=True, now_ms=issuer_now)
            except RelayLeaseError as exc:
                raise RelayLeaseError("relay-owner-activation-invalid", 503) from exc
            require(current["notBefore"] > grant["notBefore"] and current["expiresAt"] >= grant["expiresAt"]
                    and all(current[field] == grant[field] for field in grant if field not in {"notBefore", "expiresAt"}),
                    "relay-owner-activation-invalid", 503)
        require(current["notBefore"] + issuer_skew <= issuer_now < current["expiresAt"] - margin,
                "relay-owner-activation-invalid", 503)
        deadline = started + (current["expiresAt"] - issuer_now - margin) / 1000
        require(self._monotonic() < deadline, "relay-owner-activation-expired", 503)
        if superseded:
            # This refusal precedes broker mutation. The client can reacquire
            # the newer grant without accepting or reactivating its old one.
            raise RelayLeaseError("relay-owner-grant-superseded", 401)
        scope = (grant["routeTag"], grant["channelId"])
        require(scope in self._owner_activations or len(self._owner_activations) < self.config.state_sse_max_channels,
                "relay-owner-activation-capacity", 503)
        self._owner_activations[scope] = (hashlib.sha256(canonical_json_bytes(owner)).digest(), deadline)
        self._next_monotonic_expiry = min(self._next_monotonic_expiry, deadline)

    def _edge_claims(self, node_id, body, *, activated=True, writable=True):
        require(isinstance(body, dict), "state-relay-request-invalid", 400)
        try:
            lease, raw = body["lease"], bytes.fromhex(body["edgePublicKeyHex"])
            expected = self.mesh.trust.key_id if node_id == self.config.node_id else self.mesh.trusted[node_id].server_key_pin
            require(hashlib.sha256(raw).hexdigest() == expected and self.mesh.trust.verify_signed_object(lease, raw),
                    "state-relay-edge-signature-invalid", 401)
            claims = lease["payload"]
            fields = {"format", "issuer", "keyHash", "routeTag", "channelId", "role", "issuedAt", "expiresAt"}
            require(set(claims) == fields and claims["format"] == "particle-state-channel-lease/1"
                    and claims["issuer"] == node_id and claims["role"] in {"authority", "client"}
                    and isinstance(claims["keyHash"], str) and len(claims["keyHash"]) == 64
                    and type(claims["issuedAt"]) is int and type(claims["expiresAt"]) is int
                    and claims["issuedAt"] <= self._now() // 1000 < claims["expiresAt"]
                    and 0 < claims["expiresAt"] - claims["issuedAt"] <= self.config.state_sse_lease_ttl_seconds,
                    "state-relay-edge-lease-invalid", 401)
            grant = verify_owner_grant(body["ownerGrant"], self.mesh, claims["routeTag"], claims["channelId"],
                                       writable=writable, now_ms=self._now())
            if activated:
                require(self._activation(body["ownerGrant"]) is not None, "relay-owner-activation-expired", 503)
            if claims["role"] == "authority":
                require(claims["keyHash"] == hashlib.sha256(bytes.fromhex(grant["holderPublicKeyHex"])).hexdigest(),
                        "state-relay-authority-holder-mismatch", 403)
            return claims, grant
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, RelayLeaseError):
                raise
            raise RelayLeaseError("state-relay-edge-lease-invalid", 401) from exc

    async def _close(self, stream_id):
        stream = self.streams.pop(stream_id, None)
        if stream:
            await self.broker.leave(stream["routeTag"], stream["channelId"], stream["role"])

    def _refresh_prune_deadlines(self):
        wall_expiry, monotonic_expiry = float("inf"), float("inf")
        for stream in self.streams.values():
            wall_expiry = min(wall_expiry, stream["expiresAt"])
            monotonic_expiry = min(monotonic_expiry, stream["ownerDeadline"])
        for activation in self._owner_activations.values():
            monotonic_expiry = min(monotonic_expiry, activation[1])
        self._next_wall_expiry_ms = wall_expiry
        self._next_monotonic_expiry = monotonic_expiry

    async def prune(self):
        now = time.time_ns() // 1_000_000
        monotonic = self._monotonic()
        if now >= self._next_wall_expiry_ms or monotonic >= self._next_monotonic_expiry:
            for scope, activation in list(self._owner_activations.items()):
                if activation[1] <= monotonic:
                    self._owner_activations.pop(scope, None)
            for stream_id, stream in list(self.streams.items()):
                if stream["expiresAt"] <= now or stream["ownerDeadline"] <= monotonic:
                    await self._close(stream_id)
            # Closures await broker locks: include insertions and renewals that
            # arrived during cleanup, rather than refreshing from its snapshot.
            self._refresh_prune_deadlines()
        self.mesh.rpc.prune()

    async def stop(self):
        self.mesh.rpc.handler = None
        for stream_id in list(self.streams):
            await self._close(stream_id)
        self.authority = None
        self._owner_activations.clear()
        self._refresh_prune_deadlines()

    async def _rpc(self, node_id, operation, body):
        require(self.enabled, "state-relay-disabled", 503)
        require(node_id == self.config.node_id or node_id in self.mesh.trusted, "state-relay-edge-untrusted", 403)
        self._now()
        await self.prune()
        if operation in {"owner.claim", "owner.lookup", "owner.check"}:
            require(self.authority is not None, "relay-lease-authority-unavailable", 503)
            if operation == "owner.claim":
                return self.authority.claim(body)
            require(isinstance(body, dict) and set(body) == {"routeTag", "channelId"}, "relay-owner-scope-invalid", 400)
            if operation == "owner.check":
                return self.authority.check(body["routeTag"], body["channelId"])
            return self.authority.lookup(body["routeTag"], body["channelId"])
        if operation == "edge.authorize":
            # The owner checked its writable process binding before this reverse
            # RPC; the edge binds that grant to the authenticated caller here.
            claims, grant = self._edge_claims(self.config.node_id, body, activated=False, writable=False)
            require(grant["ownerNodeId"] == node_id, "state-relay-owner-mismatch", 403)
            require(self.mesh.hub.has_v3_key_hash_on_route(claims["keyHash"], claims["routeTag"]),
                    "state-relay-route-membership-inactive", 401)
            return {"authorized": True}
        if operation == "stream.close":
            stream_id = body.get("streamId") if isinstance(body, dict) else None
            require(isinstance(stream_id, str), "state-stream-invalid", 400)
            stream = self.streams.get(stream_id)
            require(stream is None or stream["edge"] == node_id, "state-stream-edge-mismatch", 403)
            await self._close(stream_id)
            return {"closed": True}
        require(operation in {"stream.open", "stream.poll", "snapshot", "publish", "publish.batch"}, "state-relay-operation-invalid", 400)
        claims, grant = self._edge_claims(node_id, body, activated=False)
        publication_batch = operation == "publish.batch"
        if publication_batch:
            # Batch support is advertised only for the local edge/owner path.
            # Remote and older owners retain the established single-message RPC.
            require(node_id == self.config.node_id and grant["ownerNodeId"] == self.config.node_id,
                    "state-publication-batch-local-only", 403)
            require(claims["role"] == "authority", "state-publication-batch-authority-required", 403)
        await self._activate_owner(body["ownerGrant"], grant)
        self._edge_claims(node_id, body)
        route, channel, role = claims["routeTag"], claims["channelId"], claims["role"]
        try:
            await self.broker.fence(route, channel, grant["transportEpoch"])
        except (ValueError, OverflowError) as exc:
            raise RelayLeaseError(str(exc), 503) from exc
        if operation == "snapshot":
            return await self.broker.snapshot(route, channel)
        if operation == "stream.open":
            client = body.get("clientId")
            require(isinstance(client, str) and 1 <= len(client.encode("utf-8")) <= 128, "state-stream-client-invalid", 400)
            require(await self.broker.enter(route, channel, role), "state-stream-capacity", 503)
            deadline = self._activation(body["ownerGrant"])
            if deadline is None:
                await self.broker.leave(route, channel, role)
                raise RelayLeaseError("relay-owner-activation-expired", 503)
            stream_id = uuid.uuid4().hex
            self.streams[stream_id] = {**claims, "edge": node_id, "clientId": client,
                "ownerDeadline": deadline,
                "transportEpoch": grant["transportEpoch"], "expiresAt": min(claims["expiresAt"] * 1000,
                    grant["expiresAt"] - self.config.state_sse_relay_clock_skew_seconds * 1000)}
            # Conservative lower bounds: removal or renewal may leave an early
            # bound until the next sweep; neither can postpone another expiry.
            self._next_wall_expiry_ms = min(self._next_wall_expiry_ms, self.streams[stream_id]["expiresAt"])
            self._next_monotonic_expiry = min(self._next_monotonic_expiry, deadline)
            return {"streamId": stream_id}
        if operation == "stream.poll":
            stream_id = body.get("streamId")
            require(isinstance(stream_id, str), "state-stream-invalid", 400)
            stream = self.streams.get(stream_id)
            require(stream and stream["edge"] == node_id and stream["routeTag"] == route and stream["channelId"] == channel
                    and stream["role"] == role and stream["keyHash"] == claims["keyHash"]
                    and stream["transportEpoch"] == grant["transportEpoch"], "state-stream-invalid", 401)
            after, generation, initial = body.get("after"), body.get("generation"), body.get("initial")
            require(type(after) is int and after >= 0 and type(initial) is bool
                    and (generation is None or isinstance(generation, str) and len(generation) == 32), "state-stream-cursor-invalid", 400)
            batch = await self.broker.wait_after(route, channel, after, role, stream["clientId"], generation, initial=initial)
            self._edge_claims(node_id, body)  # A waiting poll cannot outlive its writable grant.
            return batch
        from .state_channels import StateChannelPayloadTooLarge, _valid_message
        message, sender = body.get("message"), body.get("sender")
        message_wire = body.get("messageWire")
        wire_limit, wire_depth, wire_nodes = self.config.state_sse_max_message_bytes, 16, 512
        if publication_batch:
            from .state_channels import publication_batch_limits, valid_publication_batch
            max_messages, wire_limit = publication_batch_limits(self.config)
            wire_depth, wire_nodes = 18, 3 + 512 * max_messages
        if role == "authority":
            require(isinstance(message_wire, str), "state-publication-wire-required", 400)
            try:
                message = loads_strict(message_wire, max_bytes=wire_limit, max_depth=wire_depth,
                                       max_nodes=wire_nodes, max_string_bytes=wire_limit)
            except StrictJsonError as exc:
                raise RelayLeaseError("state-publication-wire-invalid", 400) from exc
        kinds = {"intent"} if role == "client" else {"projection", "receipt"}
        valid_message = (valid_publication_batch(message, channel, self.config) if publication_batch
                         else _valid_message(message, channel, kinds))
        require(valid_message and isinstance(sender, str)
                and 1 <= len(sender.encode("utf-8")) <= 128, "state-relay-message-invalid", 400)
        if role == "client":
            require(message.get("clientId") == sender, "state-relay-client-mismatch", 403)
            require(await self.broker.has_authority(route, channel), "state-channel-no-authority", 409)
        else:
            try:
                proof = body.get("publicationProof")
                verify_publication(proof, message, grant, now_ms=self._now(), message_wire=message_wire)
            except AuthorityProofError as exc:
                raise RelayLeaseError("state-publication-proof-invalid", 403) from exc

        async def authorize_commit():
            if node_id == self.config.node_id:
                require(self.mesh.hub.has_v3_key_hash_on_route(claims["keyHash"], claims["routeTag"]),
                        "state-relay-route-membership-inactive", 401)
            else:
                authorized = await self.mesh.rpc.call(node_id, "edge.authorize", {
                    "lease": body["lease"], "edgePublicKeyHex": body["edgePublicKeyHex"],
                    "ownerGrant": body["ownerGrant"],
                })
                require(authorized == {"authorized": True}, "state-relay-edge-authorization-invalid", 503)
            self._edge_claims(node_id, body)
            if role == "authority":
                # The broker resolves this callback under its commit lock after
                # patch validation and memory admission. Rejected writes must not
                # burn a nonce, and waiting cannot extend proof life.
                try:
                    verify_publication(proof, message, grant, now_ms=self._now(), message_wire=message_wire)
                except AuthorityProofError as exc:
                    raise RelayLeaseError("state-publication-proof-invalid", 403) from exc
                nonce = f"state-publication:{grant['holderPublicKeyHex']}:{proof['payload']['nonce']}"
                require(self.mesh.hub.check_and_mark_seen(nonce, 61), "state-publication-replayed", 409)

        try:
            if publication_batch:
                return await self.broker.publish_batch(route, channel, message["messages"], sender,
                                                       authorize=authorize_commit)
            return await self.broker.publish(route, channel, message, sender,
                                             authorize=authorize_commit)
        except StateChannelPayloadTooLarge as exc:
            raise RelayLeaseError(str(exc), 413) from exc
        except OverflowError as exc:
            raise RelayLeaseError(str(exc), 503) from exc
        except RelayLeaseError:
            raise
        except ValueError as exc:
            raise RelayLeaseError(str(exc), 400) from exc
