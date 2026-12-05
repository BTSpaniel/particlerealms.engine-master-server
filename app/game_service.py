# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Authenticated game directory and single-issuer reservations over the existing V3 mesh."""
from __future__ import annotations

import asyncio
from collections import OrderedDict
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import socket
import sqlite3
import ssl
import time
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request

from .canonical import canonical_json_bytes, content_hash_hex
from .network_contracts import RegistryError
from .session_crypto import verify_signature
from .state_channel_relay_leases import RelayLeaseError, require
from .strict_json import StrictJsonError, loads_strict
from .v2 import AdmissionLimiter, _bounded_json_request


GAME_ID = re.compile(r"[a-z][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*){1,12}\Z", re.ASCII)
TOKEN = re.compile(r"[A-Za-z0-9_-]{1,96}\Z", re.ASCII)
KEY = re.compile(r"04[0-9a-f]{128}\Z", re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
SIGNATURE = re.compile(r"[0-9a-f]{128}\Z", re.ASCII)
CODE = re.compile(r"[A-Z0-9]{6}\Z", re.ASCII)
LEASE = 20
CLOCK_SKEW = 2
TICKET_TTL = 90
ROOM_TTL = 300
PUBLISHER_TTL = 86400
PUBLISHER_RETENTION = 86400
PUBLISHER_CAPACITY = 2048
PUBLISHER_SUBJECT_CAPACITY = 16
PUBLISHER_ORIGIN_CAPACITY = 16
TICKET_ID = re.compile(r"([1-9][0-9]{8,10})-[A-Za-z0-9_-]{16,64}\Z", re.ASCII)


def ticket_expiry(ticket, now):
    match = TICKET_ID.fullmatch(ticket) if type(ticket) is str else None
    require(match is not None, "game-ticket-invalid", 400)
    issued = int(match[1])
    require(issued <= now+CLOCK_SKEW and now < issued+TICKET_TTL, "game-ticket-expired", 410)
    return issued+TICKET_TTL


def fields(body, required=(), optional=()):
    require(type(body) is dict and set(required) <= body.keys() <= set(required) | set(optional),
            "game-fields-invalid", 400)


def valid(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


class GameSessions:
    """Bounded volatile storage. A restart terminates old random session IDs."""

    def __init__(self, network_root):
        self.network_root = network_root
        self.rooms = {}
        self.codes = {}
        self.tickets = {}
        self.last_prune = None

    def _remove(self, room):
        self.rooms.pop(room["sessionId"], None)
        self.codes.pop((room["gameId"], room["protocolMajor"], room["code"]), None)

    def prune(self, now):
        if self.last_prune == now:
            return
        self.last_prune = now
        for room in list(self.rooms.values()):
            if room["expires"] <= now:
                self._remove(room)
        for ticket, value in list(self.tickets.items()):
            if value["expires"] <= now:
                self.tickets.pop(ticket)

    def view(self, room):
        return {key: ([dict(seat) for seat in room[key]] if key == "seats" else room[key]) for key in
                ("networkRootId", "gameId", "protocolMajor", "sessionId", "code", "visibility", "maxPlayers",
                 "seats", "epoch", "hostKey", "leaseExpiresAt", "sealed", "checkpoint", "checkpointSequence")}

    def _create(self, game, major, key, now, visibility, maximum, code=None, password=None):
        require(visibility in ("public", "private") and type(maximum) is int and 2 <= maximum <= 8,
                "game-room-options-invalid", 400)
        require(len(self.rooms) < 256 and sum(r["hostKey"] == key for r in self.rooms.values()) < 8,
                "game-room-limit", 429)
        require(password is None or (valid(password, DIGEST) and code is not None), "game-password-proof-invalid", 400)
        if code is None:
            while True:
                code = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(6))
                if (game, major, code) not in self.codes:
                    break
        require(valid(code, CODE), "game-code-invalid", 400)
        require((game, major, code) not in self.codes, "game-code-in-use")
        sid = secrets.token_hex(16)
        room = dict(networkRootId=self.network_root, gameId=game, protocolMajor=major, sessionId=sid,
                    code=code, maxPlayers=maximum, visibility=visibility, seats=[dict(publicKeyHex=key, seat=0)],
                    hostKey=key, epoch=1, leaseExpiresAt=now+LEASE, expires=now+ROOM_TTL, sealed=False,
                    checkpoint=None, checkpointSequence=-1, pending=None)
        if password is not None:
            salt = secrets.token_bytes(16)
            room["password"] = (salt, hashlib.sha256(salt+bytes.fromhex(password)).digest())
        self.rooms[sid] = room
        self.codes[game, major, code] = sid
        return room

    @staticmethod
    def _seat(room, key, now):
        if any(s["publicKeyHex"] == key for s in room["seats"]):
            return
        require(not room["sealed"] and now < room["leaseExpiresAt"], "game-room-closed")
        used = {s["seat"] for s in room["seats"]}
        require(len(used) < room["maxPlayers"], "game-room-full")
        room["seats"].append(dict(publicKeyHex=key, seat=next(i for i in range(room["maxPlayers"]) if i not in used)))
        room["seats"].sort(key=lambda s: s["seat"])

    def _ticket(self, game, major, key, op, body, now):
        fields(body, ["ticketId"])
        ticket_id = body["ticketId"]
        expires = ticket_expiry(ticket_id, now)
        k = (game, major, key, ticket_id)
        ticket = self.tickets.get(k)
        if ticket is None:
            require(len(self.tickets) < 1024, "game-ticket-limit", 429)
            if op != "cancel":
                require(not any(r.get("matched") and (r["gameId"], r["protocolMajor"]) == (game, major)
                                and any(s["publicKeyHex"] == key for s in r["seats"]) for r in self.rooms.values()),
                        "game-already-matched")
            for other, value in self.tickets.items():
                if other[:3] == k[:3] and value["status"] == "waiting":
                    require(op == "cancel", "game-already-queued")
                if other[:3] == k[:3] and value["status"] == "matched" and value["room"] in self.rooms:
                    require(op == "cancel", "game-already-matched")
            ticket = {"status": "cancelled" if op == "cancel" else "waiting", "expires": expires}
            self.tickets[k] = ticket
        if op == "cancel":
            require(ticket["status"] != "matched", "game-ticket-already-matched")
            ticket["status"] = "cancelled"
        elif ticket["status"] == "waiting":
            for other, candidate in self.tickets.items():
                if other[:2] == k[:2] and other[2] != key and candidate["status"] == "waiting":
                    room = self._create(game, major, other[2], now, "private", 2)
                    room["matched"] = True
                    self._seat(room, key, now)
                    for item in (ticket, candidate):
                        item.update(status="matched", room=room["sessionId"])
                    break
        result = {"ticketId": ticket_id, "status": ticket["status"]}
        if ticket["status"] == "matched":
            room = self.rooms.get(ticket["room"])
            require(room is not None, "game-room-ended", 410)
            result["session"] = self.view(room)
        return result

    def apply(self, game, major, key, op, body, now):
        self.prune(now)
        if op == "browse":
            fields(body, optional=["after"])
            cursor = body.get("after", "")
            require(type(cursor) is str and (cursor == "" or re.fullmatch(r"[0-9a-f]{32}", cursor)),
                    "game-directory-cursor-invalid", 400)
            rooms = [{"sessionId": r["sessionId"], "players": len(r["seats"]), "maxPlayers": r["maxPlayers"],
                      **({"requiresPassword": True, "code": r["code"]} if "password" in r else {})}
                     for r in self.rooms.values() if r["sessionId"] > cursor and (r["gameId"], r["protocolMajor"]) == (game, major)
                     and r["visibility"] == "public" and not r["sealed"] and now < r["leaseExpiresAt"]
                     and len(r["seats"]) < r["maxPlayers"]]
            rooms.sort(key=lambda entry: entry["sessionId"])
            return {"rooms": rooms[:32], **({"nextCursor": rooms[31]["sessionId"]} if len(rooms) > 32 else {})}
        if op == "create":
            fields(body, ["visibility", "maxPlayers"], ["code", "passwordProof"])
            return self.view(self._create(game, major, key, now, body["visibility"], body["maxPlayers"],
                                          body.get("code"), body.get("passwordProof")))
        if op in ("quickplay", "cancel"):
            return self._ticket(game, major, key, op, body, now)
        if op == "join" and "code" in body:
            fields(body, ["code"], ["passwordProof", "expectedSessionId"])
            require(valid(body["code"], CODE), "game-code-invalid", 400)
            sid = self.codes.get((game, major, body["code"]))
            if "expectedSessionId" in body:
                require(valid(body["expectedSessionId"], TOKEN) and body["expectedSessionId"] == sid,
                        "game-invite-session-mismatch")
        else:
            sid = body.get("sessionId")
            require(valid(sid, TOKEN), "game-session-invalid", 400)
        room = self.rooms.get(sid)
        require(room is not None and (room["gameId"], room["protocolMajor"]) == (game, major), "game-room-missing", 404)
        if op == "join":
            if "code" not in body:
                fields(body, ["sessionId"], ["passwordProof"])
                require(room["visibility"] == "public", "game-code-required", 403)
            if "password" in room:
                salt, expected = room["password"]
                proof = body.get("passwordProof")
                require(valid(proof, DIGEST) and hmac.compare_digest(expected, hashlib.sha256(salt+bytes.fromhex(proof)).digest()),
                        "game-password-required", 403)
            self._seat(room, key, now)
            return self.view(room)
        members = [s["publicKeyHex"] for s in room["seats"]]
        require(key in members, "game-seat-required", 403)
        if op == "resume":
            fields(body, ["sessionId"])
            return self.view(room)
        if op == "leave":
            fields(body, ["sessionId"])
            if key == room["hostKey"]:
                self._remove(room)
            else:
                room["seats"] = [s for s in room["seats"] if s["publicKeyHex"] != key]
                room["pending"] = None
            return {"left": True}
        require(type(body.get("epoch")) is int and body["epoch"] == room["epoch"], "game-stale-epoch")
        if op == "migrate":
            fields(body, ["sessionId", "epoch", "checkpoint"])
            require(key != room["hostKey"] and now >= room["leaseExpiresAt"]+CLOCK_SKEW, "game-prior-host-unfenced")
            require(room["sealed"] and valid(body["checkpoint"], DIGEST) and body["checkpoint"] == room["checkpoint"],
                    "game-agreed-checkpoint-required")
            room["seats"] = [s for s in room["seats"] if s["publicKeyHex"] != room["hostKey"]]
            room.update(hostKey=key, epoch=room["epoch"] + 1, leaseExpiresAt=now+LEASE, expires=now+ROOM_TTL, pending=None)
            return self.view(room)
        if op == "renew":
            fields(body, ["sessionId", "epoch"])
            require(key == room["hostKey"], "game-host-required", 403)
            room.update(leaseExpiresAt=now+LEASE, expires=now+ROOM_TTL)
        elif op == "checkpoint":
            fields(body, ["sessionId", "epoch", "checkpoint", "sequence"], ["acks"])
            digest, sequence = body["checkpoint"], body["sequence"]
            require(valid(digest, DIGEST) and type(sequence) is int and 0 <= sequence <= 2**53-1,
                    "game-checkpoint-invalid", 400)
            require(room["sealed"] and now < room["leaseExpiresAt"], "game-host-inactive")
            if (sequence, digest) == (room["checkpointSequence"], room["checkpoint"]):
                return self.view(room)
            require(sequence == room["checkpointSequence"]+1, "game-checkpoint-sequence")
            batch = {key}
            if "acks" in body:
                require(key == room["hostKey"] and type(body["acks"]) is list and len(body["acks"]) <= len(members),
                        "game-checkpoint-acks-invalid", 400)
                statement = canonical_json_bytes({"format": "realm-game-checkpoint-ack-v1", "networkRootId": self.network_root,
                                "gameId": game, "protocolMajor": major, "sessionId": sid, "epoch": room["epoch"],
                                "checkpoint": digest, "sequence": sequence})
                for ack in body["acks"]:
                    fields(ack, ["publicKeyHex", "signatureHex"])
                    signer = ack["publicKeyHex"]
                    require(valid(signer, KEY) and signer in members and valid(ack["signatureHex"], SIGNATURE)
                            and verify_signature(bytes.fromhex(signer), statement, bytes.fromhex(ack["signatureHex"])),
                            "game-checkpoint-ack-invalid", 401)
                    batch.add(signer)
                require(batch == set(members), "game-checkpoint-acks-incomplete")
            if key == room["hostKey"] and room["pending"] is None:
                room["pending"] = {"digest": digest, "acks": set()}
            pending = room["pending"]
            require(pending is not None and pending["digest"] == digest, "game-checkpoint-proposal-required")
            pending["acks"].update(batch)
            if pending["acks"] >= set(members):
                room.update(checkpoint=digest, checkpointSequence=sequence, pending=None)
        elif op in ("end", "start"):
            require(key == room["hostKey"] and now < room["leaseExpiresAt"], "game-host-inactive")
            if op == "end":
                fields(body, ["sessionId", "epoch"])
                self._remove(room)
                return {"ended": True}
            fields(body, ["sessionId", "epoch", "roster"])
            require(body["roster"] == members and len(members) >= 2, "game-roster-changed")
            room["sealed"] = True
        else:
            require(False, "game-operation-invalid", 400)
        return self.view(room)


def publisher_origin(value, game):
    require(type(value) is str and len(value) <= 255, "game-origin-invalid", 400)
    try:
        url = urlsplit(value)
        host = url.hostname or ""
    except ValueError:
        raise RelayLeaseError("game-origin-invalid", 400) from None
    labels = host.split(".")
    require(value == "https://" + host and len(labels) >= 2 and len(host) <= 253 and
            all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s, re.ASCII) for s in labels)
            and re.fullmatch(r"[a-z][a-z0-9-]+", labels[-1]), "game-origin-invalid", 400)
    require(game.startswith(".".join(reversed(labels)) + "."), "game-namespace-forbidden", 403)
    return host


async def verify_origin(host, record):
    """Read one fixed HTTPS resource on a pinned, public address; never follow redirects."""
    writer = None
    try:
        async with asyncio.timeout(4):
            loop = asyncio.get_running_loop()
            addresses = await loop.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            addresses_ip = [ipaddress.ip_address(row[4][0]) for row in addresses]
            require(addresses_ip and all(ip.is_global and not ip.is_multicast and not ip.is_reserved and
                        (ip.version == 4 or not (ip.is_site_local or ip.ipv4_mapped or ip.sixtofour or ip.teredo))
                        for ip in addresses_ip),
                    "game-origin-unreachable", 403)
            family, _, _, _, address = addresses[0]
            context = await asyncio.to_thread(ssl.create_default_context)
            reader, writer = await asyncio.open_connection(address[0], 443, family=family, ssl=context,
                                                           server_hostname=host, limit=8192)
            path = "/.well-known/realm-game-publisher-v1/" + record["gameId"] + ".json"
            writer.write(("GET " + path + " HTTP/1.0\r\nHost: " + host +
                          "\r\nConnection: close\r\nAccept: application/json\r\n\r\n").encode("ascii"))
            await writer.drain()
            headers = await reader.readuntil(b"\r\n\r\n")
            lines = headers.split(b"\r\n")
            require(re.match(rb"HTTP/1\.[01] 200(?: |$)", lines[0]) and
                    not any(line.lower().startswith(b"transfer-encoding:") for line in lines[1:]),
                    "game-origin-proof-required", 403)
            content = bytearray()
            while len(content) <= 2048:
                chunk = await reader.read(2049-len(content))
                if not chunk:
                    break
                content.extend(chunk)
            require(len(content) <= 2048 and loads_strict(content, max_bytes=2048, max_depth=3, max_nodes=16) == record,
                    "game-origin-proof-required", 403)
    except (OSError, TimeoutError, StrictJsonError, UnicodeError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        raise RelayLeaseError("game-origin-proof-required", 403) from None
    finally:
        if writer is not None:
            writer.close()


class GamePublishers:
    def __init__(self, config):
        self.root = config.network_root_id
        self.builtins = frozenset(config.game_builtin_ids)
        self.operators = frozenset(json.loads(config.game_operator_keys_json))
        self.registry = None

    def open(self, registry):
        if registry is None:
            return
        with registry.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS game_publishers_v1 (
                root TEXT NOT NULL, game TEXT NOT NULL, origin TEXT NOT NULL, subject TEXT NOT NULL,
                status TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(root,game))""")
        self.registry = registry

    def policy(self, game, now):
        if game in self.builtins:
            return {"status": "builtin", "gameId": game}
        require(self.registry is not None, "game-publisher-registry-unavailable", 503)
        try:
            with self.registry.lock:
                row = self.registry.db.execute("SELECT origin,subject,status,expires FROM game_publishers_v1 "
                                               "WHERE root=? AND game=?", (self.root, game)).fetchone()
        except sqlite3.Error:
            raise RelayLeaseError("game-publisher-registry-unavailable", 503) from None
        require(row is not None and row["status"] != "revoked" and now < row["expires"], "game-publisher-inactive", 403)
        return {"status": row["status"], "gameId": game, "origin": row["origin"], "publicKeyHex": row["subject"],
                "expiresAt": row["expires"]}

    def change(self, game, key, op, body, now):
        require(self.registry is not None, "game-publisher-registry-unavailable", 503)
        require(game not in self.builtins, "game-reserved-namespace", 403)
        with self.registry.transaction() as db:
            if op == "registerPublisher":
                # Expired publishers do not authorize games or consume live
                # capacity. Keep one additional lease interval for safe renewal,
                # then reclaim them so repeated expiry cannot grow storage forever.
                # Revocations remain explicit anti-reregistration tombstones.
                db.execute("DELETE FROM game_publishers_v1 WHERE root=? AND status!='revoked' AND expires<=?",
                           (self.root, now-PUBLISHER_RETENTION))
            entry = db.execute("SELECT * FROM game_publishers_v1 WHERE root=? AND game=?", (self.root, game)).fetchone()
            if op == "registerPublisher":
                fields(body, ["origin"])
                origin = body["origin"]
                require(entry is None or (entry["status"] != "revoked" and entry["subject"] == key
                                          and entry["origin"] == origin), "game-publisher-forbidden", 403)
                # A new row and an expired-row reactivation allocate one slot.
                # An active renewal is already represented in every count, so
                # it remains available at the exact limit but cannot perpetuate
                # a pre-existing over-quota origin after this policy is applied.
                allocation = int(entry is None or entry["expires"] <= now)
                count = db.execute("""SELECT COUNT(*) FROM game_publishers_v1
                    WHERE root=? AND status!='revoked' AND expires>?""", (self.root, now)).fetchone()[0]
                owned = db.execute("""SELECT COUNT(*) FROM game_publishers_v1
                    WHERE root=? AND status!='revoked' AND expires>? AND subject=?""",
                                   (self.root, now, key)).fetchone()[0]
                origin_owned = db.execute("""SELECT COUNT(*) FROM game_publishers_v1
                    WHERE root=? AND status!='revoked' AND expires>? AND origin=?""",
                                          (self.root, now, origin)).fetchone()[0]
                require(count+allocation <= PUBLISHER_CAPACITY
                        and owned+allocation <= PUBLISHER_SUBJECT_CAPACITY
                        and origin_owned+allocation <= PUBLISHER_ORIGIN_CAPACITY, "game-publisher-limit", 429)
                status = entry["status"] if entry else "community"
                db.execute("""INSERT INTO game_publishers_v1 VALUES (?,?,?,?,?,?)
                    ON CONFLICT(root,game) DO UPDATE SET expires=excluded.expires""",
                           (self.root, game, origin, key, status, now+PUBLISHER_TTL))
            else:
                fields(body)
                require(key in self.operators, "game-operator-required", 403)
                require(entry is not None, "game-publisher-missing", 404)
                require(entry["status"] != "revoked" or op == "revokePublisher", "game-publisher-revoked", 403)
                status = "reviewed" if op == "reviewPublisher" else "revoked"
                db.execute("UPDATE game_publishers_v1 SET status=? WHERE root=? AND game=?", (status, self.root, game))
        return {"status": status, "gameId": game} if status == "revoked" else self.policy(game, now)


OPERATIONS = {"create", "browse", "join", "quickplay", "cancel", "resume", "leave", "renew", "checkpoint",
              "migrate", "end", "start", "registerPublisher", "reviewPublisher", "revokePublisher"}
PUBLISHER_OPS = {"registerPublisher", "reviewPublisher", "revokePublisher"}


class GameIssuer:
    """Fence the previous process and reserve each ticket before exposing it to pairing."""

    def __init__(self, root):
        self.scope = content_hash_hex(["realm-game-issuer-v1", root])
        self.registry = None
        self.generation = None
        self.authority_ready = self.tickets_ready = float("inf")

    def open(self, registry):
        self.registry = None
        if registry is None:
            return
        generation = secrets.token_hex(16)
        with registry.transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS game_incarnations_v1(scope TEXT PRIMARY KEY, generation TEXT NOT NULL)")
            db.execute("""CREATE TABLE IF NOT EXISTS game_ticket_claims_v1(
                ticket TEXT PRIMARY KEY, generation TEXT NOT NULL, expires INTEGER NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS game_ticket_expiry_v1 ON game_ticket_claims_v1(expires)")
            old = db.execute("SELECT generation FROM game_incarnations_v1 WHERE scope=?", (self.scope,)).fetchone()
            durable = any(row[1] == "main" and row[2] for row in db.execute("PRAGMA database_list"))
            if old is None:
                require(db.execute("SELECT COUNT(*) FROM game_incarnations_v1").fetchone()[0] < 128,
                        "game-issuer-capacity", 503)
            db.execute("""INSERT INTO game_incarnations_v1 VALUES (?,?) ON CONFLICT(scope)
                       DO UPDATE SET generation=excluded.generation""", (self.scope, generation))
        # Start the quiet period *after* the transaction fenced the old owner.
        now = time.monotonic()
        self.authority_ready = now + LEASE + CLOCK_SKEW
        self.tickets_ready = self.authority_ready if durable and old is not None else now + TICKET_TTL + CLOCK_SKEW
        self.generation, self.registry = generation, registry

    def _check(self, db):
        owner = db.execute("SELECT generation FROM game_incarnations_v1 WHERE scope=?", (self.scope,)).fetchone()
        require(owner is not None and owner[0] == self.generation, "game-issuer-fenced", 503)

    def authorize(self, key, cmd, now):
        registry = self.registry
        require(registry is not None, "game-issuer-registry-required", 503)
        is_ticket = cmd["operation"] in ("quickplay", "cancel")
        ready = self.tickets_ready if is_ticket else self.authority_ready
        remaining = ready - time.monotonic()
        if remaining > 0 and not is_ticket:
            raise RelayLeaseError("game-issuer-starting", 503, retry_after_seconds=int(remaining)+1)
        if not is_ticket:
            try:
                with registry.lock:
                    self._check(registry.db)
            except sqlite3.Error:
                raise RelayLeaseError("game-issuer-registry-unavailable", 503) from None
            return
        fields(cmd["body"], ["ticketId"])
        ticket = cmd["body"]["ticketId"]
        expires = ticket_expiry(ticket, now)
        fingerprint = content_hash_hex(["realm-game-ticket-v1", self.scope, cmd["gameId"], cmd["protocolMajor"], key, ticket])
        with registry.transaction() as db:
            self._check(db)
            # Keep tombstones through the whole accepted clock-skew window. No
            # person, room, session, grant, or recoverable ticket is persisted.
            db.execute("DELETE FROM game_ticket_claims_v1 WHERE expires<=?", (now-CLOCK_SKEW,))
            claimed = db.execute("SELECT generation FROM game_ticket_claims_v1 WHERE ticket=?", (fingerprint,)).fetchone()
            if claimed:
                require(claimed[0] == self.generation, "game-ticket-prior-generation", 410)
            if remaining > 0:
                raise RelayLeaseError("game-issuer-starting", 503, retry_after_seconds=int(remaining)+1)
            if not claimed:
                require(db.execute("SELECT COUNT(*) FROM game_ticket_claims_v1").fetchone()[0] < 4096,
                        "game-ticket-storage-limit", 429)
                db.execute("INSERT INTO game_ticket_claims_v1 VALUES (?,?,?)", (fingerprint, self.generation, expires))


class GameService:
    def __init__(self, mesh):
        self.mesh, self.cfg, self.trust = mesh, mesh.config, mesh.trust
        self.issuer = self.cfg.game_issuer_node_id or self.cfg.node_id
        if self.issuer != self.cfg.node_id and self.issuer not in mesh.trusted:
            raise ValueError("game issuer must be an approved master")
        self.rooms = GameSessions(self.cfg.network_root_id)
        self.owner = GameIssuer(self.cfg.network_root_id)
        self.publishers = GamePublishers(self.cfg)
        if (len(self.publishers.builtins) > 128 or not all(valid(g, GAME_ID) and len(g) <= 128 for g in self.publishers.builtins)
            or len(self.publishers.operators) > 32 or not all(valid(k, KEY) for k in self.publishers.operators)):
            raise ValueError("invalid configured game or operator identity")
        self.receipts = OrderedDict()
        self.serial = asyncio.Lock()
        self.origin_slots = asyncio.Semaphore(4)
        self.wall_anchor, self.mono_anchor = time.time(), time.monotonic()
        self.running = 0
        self.mesh.rpc.handlers["game.command"] = self.forwarded
        self.limit = AdmissionLimiter(per_client_burst=64, per_client_refill=12,
                                      global_burst=256, global_refill=128)

    async def start(self, registry):
        if self.issuer == self.cfg.node_id:
            await asyncio.to_thread(self.publishers.open, registry)
            await asyncio.to_thread(self.owner.open, registry)
            self.rooms = GameSessions(self.cfg.network_root_id)
            self.receipts.clear()
            self.wall_anchor, self.mono_anchor = time.time(), time.monotonic()

    def now(self):
        wall = time.time()
        require(abs(wall-self.wall_anchor-(time.monotonic()-self.mono_anchor)) <= 1.0, "game-clock-unstable", 503)
        return int(wall)

    def verify_command(self, body):
        fields(body, ["publicKeyHex", "grant", "signatureHex", "command"])
        key, command = body["publicKeyHex"], body["command"]
        fields(command, ["format", "networkRootId", "gameId", "protocolMajor", "requestId", "issuedAt", "operation", "body"])
        require(command["format"] == "realm-game-command-v1" and command["networkRootId"] == self.cfg.network_root_id,
                "game-network-mismatch", 403)
        require(valid(command["gameId"], GAME_ID) and len(command["gameId"]) <= 128
                and type(command["protocolMajor"]) is int and 1 <= command["protocolMajor"] <= 65535
                and valid(command["requestId"], TOKEN) and type(command["operation"]) is str
                and command["operation"] in OPERATIONS and type(command["body"]) is dict
                and type(command["issuedAt"]) is int, "game-command-invalid", 400)
        now = self.now()
        require(now-30 <= command["issuedAt"] <= now+2, "game-command-expired", 401)
        require(valid(key, KEY) and type(body["signatureHex"]) is str and re.fullmatch(r"[0-9a-f]{128}", body["signatureHex"])
                and verify_signature(bytes.fromhex(key), canonical_json_bytes(command), bytes.fromhex(body["signatureHex"])),
                "game-device-proof-required", 401)
        return key, command

    def checked_result(self, payload, key, cmd):
        require(isinstance(payload, dict) and payload.get("format") == "realm-game-result-v1" and
                self.mesh.v3._context_matches(payload) and payload.get("issuerNodeId") == self.issuer and
                payload.get("requestId") == cmd["requestId"] and payload.get("subjectKey") == key and
                payload.get("commandHash") == content_hash_hex(cmd) and payload.get("gameId") == cmd["gameId"]
                and payload.get("protocolMajor") == cmd["protocolMajor"] and type(payload.get("expiresAt")) is int
                and self.now() < payload["expiresAt"] and type(payload.get("publisher")) is dict
                and type(payload.get("result")) is dict, "game-issuer-proof-invalid", 503)
        policy = payload["publisher"]
        require(policy.get("gameId") == cmd["gameId"] and policy.get("status") in
                (("revoked",) if cmd["operation"] == "revokePublisher" else ("community", "reviewed", "builtin")),
                "game-publisher-forbidden", 403)

    async def handle(self, request):
        key, cmd = self.verify_command(request)
        require(self.trust.verify_admission_v3(request["grant"], key, "opaque-rendezvous"),
                "game-admission-required", 401)
        if self.issuer == self.cfg.node_id:
            proof = await self.execute(key, cmd)
            authority = {"proof": proof, "signingPublicKeyHex": self.trust.public_key_raw.hex()}
        else:
            require(self.cfg.node_mesh_enabled, "game-issuer-unavailable", 503)
            wrapped = {"context": self.mesh.v3._context(), "request": request, "senderKeyHex": self.trust.public_key_raw.hex()}
            reply = await self.mesh.rpc.call(self.issuer, "game.command", wrapped)
            fields(reply, ["proof", "issuerKeyHex"])
            require(valid(reply["issuerKeyHex"], KEY), "game-issuer-key-invalid", 503)
            raw = bytes.fromhex(reply["issuerKeyHex"])
            require(hashlib.sha256(raw).hexdigest() == self.mesh.trusted[self.issuer].server_key_pin
                    and self.trust.verify_signed_object(reply["proof"], raw), "game-issuer-proof-invalid", 503)
            payload = reply["proof"]["payload"]
            self.checked_result(payload, key, cmd)
            authority = {"proof": reply["proof"], "signingPublicKeyHex": reply["issuerKeyHex"]}
            proof = self.trust.sign_object(payload)
        return {"result": proof["payload"]["result"], "proof": proof, "authorityProof": authority}

    async def forwarded(self, node, operation, wrapper):
        require(self.cfg.node_mesh_enabled and self.issuer == self.cfg.node_id and node in self.mesh.trusted,
                "game-node-forbidden", 403)
        fields(wrapper, ["context", "request", "senderKeyHex"])
        require(type(wrapper["context"]) is dict and self.mesh.v3._context_matches(wrapper["context"]) and
                valid(wrapper["senderKeyHex"], KEY), "game-network-mismatch", 403)
        raw = bytes.fromhex(wrapper["senderKeyHex"])
        require(hashlib.sha256(raw).hexdigest() == self.mesh.trusted[node].server_key_pin, "game-node-key-invalid", 403)
        request = wrapper["request"]
        key, cmd = self.verify_command(request)
        grant = request["grant"]
        require(self.trust.verify_signed_object(grant, raw), "game-admission-required", 401)
        claims = grant["payload"]
        now = self.now()
        require(claims.get("format") == "particle-admission/3" and claims.get("issuer") == node and
                claims.get("protocol") == "particle-session/3" and claims.get("keyHash") == hashlib.sha256(bytes.fromhex(key)).hexdigest()
                and type(claims.get("capabilities")) is list and "opaque-rendezvous" in claims["capabilities"]
                and type(claims.get("issuedAt")) is int and type(claims.get("expiresAt")) is int and
                claims["issuedAt"] <= now < claims["expiresAt"], "game-admission-required", 401)
        proof = await self.execute(key, cmd)
        return {"proof": proof, "issuerKeyHex": self.trust.public_key_raw.hex()}

    async def execute(self, key, cmd):
        require(self.running < 32, "game-busy", 503)
        self.running += 1
        try:
            return await self._execute(key, cmd)
        finally:
            self.running -= 1

    async def _execute(self, key, cmd):
        game, major, op, body = cmd["gameId"], cmd["protocolMajor"], cmd["operation"], cmd["body"]
        require(cmd["issuedAt"] > int(self.wall_anchor)+2, "game-issuer-restarted", 409)
        if op == "registerPublisher":
            fields(body, ["origin"])
            require(self.publishers.registry is not None and game not in self.publishers.builtins, "game-registration-unavailable", 403)
            host = publisher_origin(body["origin"], game)
            require(not self.origin_slots.locked(), "game-origin-capacity", 429)
            async with self.origin_slots:
                await verify_origin(host, {"format": "realm-game-origin-v1", "networkRootId": self.cfg.network_root_id,
                                          "gameId": game, "publicKeyHex": key})
        async with self.serial:
            now = self.now()
            require(now-30 <= cmd["issuedAt"] <= now+2, "game-command-expired", 401)
            await asyncio.to_thread(self.owner.authorize, key, cmd, now)
            require(self.now()-now <= CLOCK_SKEW, "game-issuer-storage-timeout", 503)
            while self.receipts and next(iter(self.receipts.values()))[0] <= now:
                self.receipts.popitem(last=False)
            rid, digest = (key, cmd["requestId"]), content_hash_hex(cmd)
            receipt = self.receipts.get(rid)
            if receipt is not None:
                require(receipt[1] == digest, "game-request-id-conflict")
            if op in PUBLISHER_OPS:
                # Mutations are committed once; a replay does not undo a later revocation.
                if receipt is None:
                    require(len(self.receipts) < 2048, "game-receipt-limit", 429)
                    result = await asyncio.to_thread(self.publishers.change, game, key, op, body, now)
                elif op == "revokePublisher":
                    result = receipt[2]
                else:
                    result = await asyncio.to_thread(self.publishers.policy, game, now)
                policy = result
            else:
                policy = (self.publishers.policy(game, now) if game in self.publishers.builtins
                          else await asyncio.to_thread(self.publishers.policy, game, now))
                if receipt is not None:
                    result = receipt[2]
                    session = result.get("session", result)
                    if session.get("sessionId"):
                        room = self.rooms.rooms.get(session["sessionId"])
                        require(room is not None and now < room["expires"] and
                                any(seat["publicKeyHex"] == key for seat in room["seats"]), "game-seat-expired", 410)
                        current = self.rooms.view(room)
                        result = {**result, "session": current} if "session" in result else current
                else:
                    if op not in ("browse", "resume"):
                        require(len(self.receipts) < 2048, "game-receipt-limit", 429)
                    result = self.rooms.apply(game, major, key, op, body, now)
            if op not in ("browse", "resume") and receipt is None:
                self.receipts[rid] = (now+33, digest, result)
            expires = min(now+10, policy.get("expiresAt", now+10))
            return self.trust.sign_object({**self.mesh.v3._context(), "format": "realm-game-result-v1", "issuerNodeId": self.issuer,
                  "subjectKey": key, "gameId": game, "protocolMajor": major, "requestId": cmd["requestId"],
                  "commandHash": digest, "publisher": policy, "expiresAt": expires, "result": result})

    def router(self):
        router = APIRouter()

        @router.post("/v3/games")
        async def command(request: Request):
            if not self.limit.allow(request.client.host if request.client else "unknown"):
                raise HTTPException(status_code=429, detail="game-rate-limit", headers={"Retry-After": "1"})
            body = await _bounded_json_request(request, min(8192, self.cfg.max_frame_bytes))
            try:
                return await self.handle(body)
            except (RelayLeaseError, RegistryError) as exc:
                retry = getattr(exc, "retry_after_seconds", None)
                raise HTTPException(status_code=exc.status, detail=exc.code,
                                    headers={"Retry-After": str(retry)} if retry else None) from exc

        return router
