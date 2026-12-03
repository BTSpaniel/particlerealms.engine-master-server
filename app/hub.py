# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
Masterserver/app/hub.py — all server-side state, in memory only (network
plan §6/§43 no-logging policy: no access logs, no message logs, no IP
database, no peer-history database — everything here resets on restart).

The Hub does not interpret identity/trust/groups (network plan §12): it
tracks opaque session and route identifiers, plus caller-supplied replay
domains and authenticated principal identifiers. Routes are dynamic (network
plan §9) — there is no create-route call, only attach (which creates the route
entry on first attach) and detach (which removes it once empty).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
import uuid

from .config import Config
from .metrics import Metrics, metrics as default_metrics
from .rate_limits import RateLimiterRegistry, TokenBucket
from .ws_io import send_json_frame


REPLAY_PUBLIC = "public"
REPLAY_NODE = "node"
REPLAY_NODE_RPC = "node-rpc"
REPLAY_FEDERATION = "federation"
REPLAY_STATE_CHANNEL = "state-channel"

# Preserve the configured process-wide bound while reserving capacity for
# trusted control planes. Public traffic receives the largest share because
# its admitted message rate is highest, but it cannot consume any trusted
# partition. Per-principal divisors keep one authenticated producer below its
# domain ceiling without reducing ordinary public signaling below its 20/s
# sustained rate over the default replay window.
_REPLAY_DOMAIN_WEIGHTS = {
    REPLAY_PUBLIC: 8,
    REPLAY_NODE: 4,
    REPLAY_NODE_RPC: 1,
    REPLAY_FEDERATION: 1,
    REPLAY_STATE_CHANNEL: 2,
}
_REPLAY_WEIGHT_TOTAL = sum(_REPLAY_DOMAIN_WEIGHTS.values())
_REPLAY_PRINCIPAL_DIVISORS = {
    REPLAY_PUBLIC: 8,
    REPLAY_NODE: 2,
    REPLAY_NODE_RPC: 2,
    REPLAY_FEDERATION: 2,
    REPLAY_STATE_CHANNEL: 4,
}


class Hub:
    def __init__(self, config: Config, metrics: Metrics | None = None):
        self.config = config
        self.metrics = metrics or default_metrics
        self.sessions: dict[str, dict] = {}
        self.routes: dict[str, dict[str, float]] = {}
        self._seen: dict[str, dict[str, dict[str, float]]] = {
            domain: {} for domain in _REPLAY_DOMAIN_WEIGHTS
        }
        self._seen_sizes: dict[str, int] = {domain: 0 for domain in _REPLAY_DOMAIN_WEIGHTS}
        self._outbound_queued_bytes = 0
        self.rate_limiter = RateLimiterRegistry()
        self.global_message_limiter = TokenBucket(
            config.message_global_burst, config.message_global_per_second,
        )

    # ── Sessions ──────────────────────────────────────────────────────────

    def create_session(self, websocket) -> str:
        session_id = uuid.uuid4().hex
        if getattr(websocket, "_particle_send_lock", None) is None:
            setattr(websocket, "_particle_send_lock", asyncio.Lock())
        setattr(websocket, "_particle_send_timeout", self.config.outbound_send_timeout_seconds)
        self.sessions[session_id] = {
            "ws": websocket,
            "proven": False,
            "challenge": None,
            "public_key_raw": None,
            "identity_key_hex": None,
            "identity_key_id": None,
            "created_at": time.monotonic(),
            "last_heartbeat": time.monotonic(),
            "routes": set(),
            "encryption_key_hex": None,
            "encryption_key_id": None,
            "protocol_version": 1,
            "last_signal_sequence": -1,
            "outbound_queue": asyncio.Queue(maxsize=self.config.outbound_queue_frames),
            "outbound_bytes": 0,
            "writer_task": None,
            "discovery_cursors": {},
        }
        self.metrics.increment("sessions_created")
        self.metrics.gauge("active_sessions", len(self.sessions))
        return session_id

    def remove_session(self, session_id: str) -> None:
        sess = self.sessions.pop(session_id, None)
        if not sess:
            return
        writer_task = sess.get("writer_task")
        if writer_task is not None:
            writer_task.cancel()
        self._outbound_queued_bytes = max(0, self._outbound_queued_bytes - sess["outbound_bytes"])
        sess["outbound_bytes"] = 0
        self.metrics.gauge("outbound_queued_bytes", self._outbound_queued_bytes)
        for route_id in list(sess["routes"]):
            self.detach_route(session_id, route_id)
        self.rate_limiter.drop_session(session_id)
        self.metrics.increment("sessions_removed")
        self.metrics.gauge("active_sessions", len(self.sessions))

    def touch_heartbeat(self, session_id: str) -> None:
        sess = self.sessions.get(session_id)
        if sess:
            sess["last_heartbeat"] = time.monotonic()

    def session_count(self) -> int:
        return len(self.sessions)

    def session_replay_principal(self, session_id: str) -> str:
        """Return the stable public-key identity for a proven public session."""
        session = self.sessions[session_id]
        identity_key_id = session.get("identity_key_id")
        if isinstance(identity_key_id, str) and identity_key_id:
            return identity_key_id
        public_key = session.get("public_key_raw")
        if session.get("proven") is not True or not isinstance(public_key, bytes) or not public_key:
            raise ValueError("replay principal requires a proven public-key session")
        return hashlib.sha256(public_key).hexdigest()

    def set_v2_identity(self, session_id: str, identity_key_hex: str, encryption_key_hex: str) -> None:
        sess = self.sessions[session_id]
        sess["protocol_version"] = 2
        sess["identity_key_hex"] = identity_key_hex
        sess["identity_key_id"] = hashlib.sha256(bytes.fromhex(identity_key_hex)).hexdigest()
        sess["encryption_key_hex"] = encryption_key_hex
        sess["encryption_key_id"] = hashlib.sha256(bytes.fromhex(encryption_key_hex)).hexdigest()

    def set_v3_identity(self, session_id: str, identity_key_hex: str, encryption_key_hex: str) -> None:
        sess = self.sessions[session_id]
        sess["protocol_version"] = 3
        sess["identity_key_hex"] = identity_key_hex
        sess["identity_key_id"] = hashlib.sha256(bytes.fromhex(identity_key_hex)).hexdigest()
        sess["encryption_key_hex"] = encryption_key_hex
        sess["encryption_key_id"] = hashlib.sha256(bytes.fromhex(encryption_key_hex)).hexdigest()

    def peer_descriptor(self, session_id: str) -> dict | None:
        sess = self.sessions.get(session_id)
        if not sess or not sess.get("proven") or sess.get("protocol_version") != 2:
            return None
        return {
            "sessionId": session_id,
            "encryptionKeyHex": sess["encryption_key_hex"],
            "keyId": sess["encryption_key_id"],
        }

    async def send_session(self, session_id: str, data: dict) -> bool:
        """Queue one bounded outbound message without blocking other peers."""
        sess = self.sessions.get(session_id)
        if sess is None:
            return False
        encoded_bytes = len(json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        queue = sess["outbound_queue"]
        if queue.full() or sess["outbound_bytes"] + encoded_bytes > self.config.outbound_queue_bytes:
            self.metrics.increment("outbound_queue_rejections")
            self.metrics.gauge("outbound_queued_bytes", self._outbound_queued_bytes)
            try:
                await asyncio.wait_for(
                    sess["ws"].close(code=1013, reason="slow client"), timeout=1.0,
                )
            except Exception:
                pass
            return False
        queue.put_nowait((data, encoded_bytes))
        sess["outbound_bytes"] += encoded_bytes
        self._outbound_queued_bytes += encoded_bytes
        if sess["writer_task"] is None or sess["writer_task"].done():
            sess["writer_task"] = asyncio.create_task(self._writer_loop(session_id, sess))
        self.metrics.gauge("outbound_queued_bytes", self._outbound_queued_bytes)
        return True

    async def _writer_loop(self, session_id: str, sess: dict) -> None:
        queue = sess["outbound_queue"]
        try:
            while self.sessions.get(session_id) is sess:
                data, encoded_bytes = await queue.get()
                try:
                    await send_json_frame(sess["ws"], data)
                finally:
                    if self.sessions.get(session_id) is sess:
                        sess["outbound_bytes"] = max(0, sess["outbound_bytes"] - encoded_bytes)
                        self._outbound_queued_bytes = max(0, self._outbound_queued_bytes - encoded_bytes)
                    queue.task_done()
                    self.metrics.gauge("outbound_queued_bytes", self._outbound_queued_bytes)
        except asyncio.CancelledError:
            raise
        except Exception:
            self.metrics.increment("outbound_writer_failures")

    # ── Routes (network plan §9) ──────────────────────────────────────────

    def attach_route(
        self,
        session_id: str,
        route_id: str,
        ttl_seconds: float | None = None,
        max_routes: int | None = None,
    ) -> None:
        sess = self.sessions.get(session_id)
        if sess is None:
            raise KeyError("unknown session")
        route_limit = self.config.max_routes_per_session if max_routes is None else max_routes
        if route_id not in sess["routes"] and len(sess["routes"]) >= route_limit:
            raise ValueError("too-many-routes")
        ttl = ttl_seconds if ttl_seconds is not None else self.config.route_lease_seconds
        route = self.routes.setdefault(route_id, {})
        route[session_id] = time.monotonic() + ttl
        sess["routes"].add(route_id)
        self.metrics.increment("route_attachments")
        self.metrics.gauge("active_routes", len(self.routes))

    def heartbeat_route(self, session_id: str, route_id: str, ttl_seconds: float | None = None) -> bool:
        route = self.routes.get(route_id)
        if not route or session_id not in route:
            return False
        ttl = ttl_seconds if ttl_seconds is not None else self.config.route_lease_seconds
        route[session_id] = time.monotonic() + ttl
        return True

    def detach_route(self, session_id: str, route_id: str) -> None:
        route = self.routes.get(route_id)
        if route is not None:
            route.pop(session_id, None)
            if not route:
                self.routes.pop(route_id, None)
        sess = self.sessions.get(session_id)
        if sess is not None:
            sess["routes"].discard(route_id)
        self.metrics.increment("route_detachments")
        self.metrics.gauge("active_routes", len(self.routes))

    def route_subscribers(self, route_id: str, exclude: str | None = None) -> list[str]:
        route = self.routes.get(route_id)
        if not route:
            return []
        now = time.monotonic()
        return [sid for sid, expires_at in route.items() if expires_at > now and sid != exclude]

    def route_attachment_is_live(self, session_id: str, route_id: str) -> bool:
        route = self.routes.get(route_id)
        return route is not None and route.get(session_id, 0.0) > time.monotonic()

    def has_v3_key_hash_on_route(self, key_hash: str, route_id: str) -> bool:
        """True only while a proven V3 identity has a live lease on the route."""
        if not isinstance(key_hash, str) or len(key_hash) != 64:
            return False
        route = self.routes.get(route_id)
        if not route:
            return False
        now = time.monotonic()
        for session_id, expires_at in route.items():
            session = self.sessions.get(session_id)
            if (
                expires_at > now
                and session is not None
                and session.get("proven") is True
                and session.get("protocol_version") == 3
                and isinstance(session.get("identity_key_id"), str)
                and hmac.compare_digest(session["identity_key_id"], key_hash)
            ):
                return True
        return False

    def route_peer_descriptors(self, route_id: str, exclude: str | None = None) -> list[dict]:
        descriptors = []
        for session_id in self.route_subscribers(route_id, exclude=exclude):
            descriptor = self.peer_descriptor(session_id)
            if descriptor is not None:
                descriptors.append(descriptor)
        return descriptors

    def v3_peer_descriptor(self, session_id: str) -> dict | None:
        sess = self.sessions.get(session_id)
        if not sess or not sess.get("proven") or sess.get("protocol_version") != 3:
            return None
        return {
            "sessionId": session_id,
            "identityKeyHex": sess["identity_key_hex"],
            "identityKeyId": sess["identity_key_id"],
            "encryptionKeyHex": sess["encryption_key_hex"],
            "keyId": sess["encryption_key_id"],
        }

    def v3_route_peer_descriptors(self, route_id: str, exclude: str | None = None) -> list[dict]:
        descriptors = []
        for session_id in self.route_subscribers(route_id, exclude=exclude):
            descriptor = self.v3_peer_descriptor(session_id)
            if descriptor is not None:
                descriptors.append(descriptor)
        return descriptors

    def bounded_peer_window(
        self,
        requester_id: str,
        route_id: str,
        peers: list[dict],
        limit: int,
    ) -> list[dict]:
        """Return a stable, rotating bounded peer window without starving large routes."""
        unique = {
            peer["sessionId"]: peer
            for peer in peers
            if isinstance(peer, dict) and isinstance(peer.get("sessionId"), str)
            and peer["sessionId"] != requester_id
        }
        ordered = [unique[session_id] for session_id in sorted(unique)]
        if len(ordered) <= limit:
            return ordered
        session = self.sessions.get(requester_id)
        if session is None:
            return ordered[:limit]
        cursors = session["discovery_cursors"]
        cursor = cursors.get(route_id)
        if not isinstance(cursor, int):
            seed = hashlib.sha256(f"{requester_id}\0{route_id}".encode("utf-8")).digest()
            cursor = int.from_bytes(seed[:8], "big") % len(ordered)
        window = [ordered[(cursor + offset) % len(ordered)] for offset in range(limit)]
        cursors[route_id] = (cursor + limit) % len(ordered)
        self.metrics.increment("peer_discovery_windows")
        return window

    def prune_routes(self) -> int:
        now = time.monotonic()
        removed = 0
        for route_id in list(self.routes.keys()):
            route = self.routes[route_id]
            for sid in list(route.keys()):
                if route[sid] <= now:
                    del route[sid]
                    removed += 1
                    sess = self.sessions.get(sid)
                    if sess is not None:
                        sess["routes"].discard(route_id)
            if not route:
                del self.routes[route_id]
        return removed

    def prune_stale_sessions(self) -> list[str]:
        now = time.monotonic()
        stale = [
            sid for sid, sess in self.sessions.items()
            if now - sess["last_heartbeat"] > self.config.session_stale_seconds
        ]
        for sid in stale:
            websocket = self.sessions[sid]["ws"]
            self.remove_session(sid)
            try:
                asyncio.get_running_loop().create_task(_close_stale_socket(websocket))
            except RuntimeError:
                pass
        return stale

    # ── Dedupe (network plan §29) ─────────────────────────────────────────

    def check_and_mark_seen(
        self,
        dedupe_key: str,
        ttl_seconds: float,
        *,
        domain: str,
        principal: str,
    ) -> bool:
        if domain not in self._seen:
            raise ValueError("unknown replay domain")
        if not isinstance(principal, str) or not principal:
            raise ValueError("replay principal must be non-empty")

        now = time.monotonic()
        partition = self._seen[domain]
        principal_seen = partition.get(principal)
        expires_at = principal_seen.get(dedupe_key) if principal_seen is not None else None
        if expires_at is not None and expires_at > now:
            return False

        if expires_at is None:
            domain_capacity = max(
                1,
                self.config.max_dedupe_entries * _REPLAY_DOMAIN_WEIGHTS[domain] // _REPLAY_WEIGHT_TOTAL,
            )
            principal_capacity = max(1, domain_capacity // _REPLAY_PRINCIPAL_DIVISORS[domain])
            if (
                principal_seen is not None and len(principal_seen) >= principal_capacity
                or self._seen_sizes[domain] >= domain_capacity
            ):
                self._prune_dedupe(now, domain=domain)
                principal_seen = partition.get(principal)
            if (
                principal_seen is not None and len(principal_seen) >= principal_capacity
                or self._seen_sizes[domain] >= domain_capacity
            ):
                self.metrics.increment("dedupe_capacity_rejections")
                return False
            if principal_seen is None:
                # Allocate principal state only after all capacity checks pass.
                principal_seen = {}
                partition[principal] = principal_seen
            self._seen_sizes[domain] += 1

        principal_seen[dedupe_key] = now + ttl_seconds
        return True

    def prune_dedupe(self) -> int:
        return self._prune_dedupe(time.monotonic())

    def _prune_dedupe(self, now: float, *, domain: str | None = None) -> int:
        removed = 0
        domains = (domain,) if domain is not None else tuple(self._seen)
        for current_domain in domains:
            partition = self._seen[current_domain]
            domain_removed = 0
            for principal, principal_seen in list(partition.items()):
                stale_keys = [key for key, expires_at in principal_seen.items() if expires_at <= now]
                for key in stale_keys:
                    del principal_seen[key]
                if not principal_seen:
                    del partition[principal]
                domain_removed += len(stale_keys)
            self._seen_sizes[current_domain] -= domain_removed
            removed += domain_removed
        return removed


async def _close_stale_socket(websocket) -> None:
    try:
        await asyncio.wait_for(websocket.close(code=1001, reason="stale session"), timeout=1.0)
    except Exception:
        pass
