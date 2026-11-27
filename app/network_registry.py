# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Opt-in durable network discovery and aggregate accounting, never a mint authority.

The database has a fixed page ceiling. DELETE journaling reserves an additional
database-sized allowance; temporary query storage stays in memory. This is a
component cap, not a substitute for the canonical project's storage reservation.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from settlement.contracts import MAX_BODY_BYTES, SettlementError, canonical, parse_json
from .network_contracts import (DAY_MS, DESCRIPTOR_FORMAT, KEY, REPORT_FORMAT, RegistryError, authority_identity,
                                descriptor, digest, exact, integer, report_body, report_digest, require, token, verify_signed)

STORE_FORMAT = "particle-network-registry-store-v1"
MAX_PAGE_CACHE_KIB = 64 * 1024
_DEFAULT_PAGE_CACHE = object()


class NetworkRegistry:
    def __init__(self, database_path, trusted_roots, *, max_networks=256, max_reports=8192, max_bytes=64_000_000,
                 max_report_age_ms=3 * DAY_MS, clock=None, quorum_verifier=None, page_cache_kib=_DEFAULT_PAGE_CACHE):
        self.clock = clock or (lambda: time.time_ns() // 1_000_000)
        self.quorum_verifier = quorum_verifier
        self.trusted_roots = dict(trusted_roots)
        require(len(self.trusted_roots) <= 256, "registry-root-limit")
        for root, key in self.trusted_roots.items():
            token(root)
            require(type(key) is str and KEY.fullmatch(key), "registry-root-key-invalid")
        self.max_networks = integer(max_networks, 1, 4096)
        self.max_reports = integer(max_reports, 1, 100_000)
        self.max_bytes = integer(max_bytes, 2_097_152, 5_000_000_000)
        self.max_report_age_ms = integer(max_report_age_ms, DAY_MS, 30 * DAY_MS)
        if page_cache_kib is not _DEFAULT_PAGE_CACHE:
            integer(page_cache_kib, 1, MAX_PAGE_CACHE_KIB)
        self.lock = threading.RLock()
        self.closed = False
        path = str(database_path)
        if path != ":memory:":
            target = Path(path)
            require(target.is_absolute() and target.parent.is_dir() and not target.is_symlink(), "registry-database-path-invalid")
            require(not Path(path + "-wal").exists(), "registry-database-wal-migration-required", 503)
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=5)
        self.db.row_factory = sqlite3.Row
        try:
            if page_cache_kib is not _DEFAULT_PAGE_CACHE:
                # A negative value suggests KiB for main's pager on this connection.
                self.db.execute(f"PRAGMA main.cache_size={-page_cache_kib}")
                applied_cache = self.db.execute("PRAGMA main.cache_size").fetchone()[0]
                require(applied_cache == -page_cache_kib, "registry-page-cache-unavailable", 503)
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA temp_store=MEMORY")
            self.db.execute("PRAGMA busy_timeout=5000")
            self.db.execute("PRAGMA synchronous=FULL")
            mode = self.db.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            require(mode in {"delete", "memory"}, "registry-journal-mode-invalid", 503)
            self.db.execute("PRAGMA journal_size_limit=0")
            page_size = self.db.execute("PRAGMA page_size").fetchone()[0]
            # One full rollback journal plus framing headroom always fits in max_bytes.
            self.max_pages = (self.max_bytes - 1_048_576) // (2 * (page_size + 8))
            require(self.db.execute("PRAGMA page_count").fetchone()[0] <= self.max_pages, "registry-storage-limit", 503)
            applied = self.db.execute(f"PRAGMA max_page_count={self.max_pages}").fetchone()[0]
            require(applied == self.max_pages, "registry-storage-limit", 503)
            with self.transaction() as db:
                db.execute("CREATE TABLE IF NOT EXISTS registry_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                version = db.execute("SELECT value FROM registry_meta WHERE key='format'").fetchone()
                require(version is None or version[0] == STORE_FORMAT, "registry-schema-unsupported", 503)
                db.execute("INSERT OR IGNORE INTO registry_meta VALUES ('format', ?)", (STORE_FORMAT,))
                db.execute("""CREATE TABLE IF NOT EXISTS registry_networks (
                    registration_id TEXT PRIMARY KEY, root_id TEXT NOT NULL, network_id TEXT NOT NULL, ledger_id TEXT NOT NULL,
                    revision INTEGER NOT NULL, descriptor TEXT NOT NULL, authority TEXT NOT NULL, registered_at INTEGER NOT NULL,
                    UNIQUE(root_id,network_id))""")
                db.execute("CREATE INDEX IF NOT EXISTS registry_ledger_networks ON registry_networks(ledger_id)")
                db.execute("""CREATE TABLE IF NOT EXISTS registry_reports (
                    ledger_id TEXT NOT NULL, epoch INTEGER NOT NULL, digest TEXT NOT NULL, envelope TEXT NOT NULL,
                    authority TEXT NOT NULL, verification TEXT NOT NULL, received_at INTEGER NOT NULL,
                    PRIMARY KEY(ledger_id,epoch))""")
                db.execute("""CREATE TABLE IF NOT EXISTS registry_conflicts (
                    ledger_id TEXT NOT NULL, epoch INTEGER NOT NULL, alternate_digest TEXT NOT NULL,
                    alternate_envelope TEXT NOT NULL, observed_at INTEGER NOT NULL,
                    PRIMARY KEY(ledger_id,epoch), FOREIGN KEY(ledger_id,epoch) REFERENCES registry_reports(ledger_id,epoch))""")
        except BaseException:
            self.db.close()
            raise

    @classmethod
    def from_config_file(cls, path, *, quorum_verifier=None):
        file = Path(path)
        with file.open("rb") as stream:
            config = parse_json(stream.read(MAX_BODY_BYTES + 1))
        exact(config, {"enabled", "databasePath", "trustedRoots"},
              {"maxNetworks", "maxReports", "maxBytes", "maxReportAgeMs", "pageCacheKiB"})
        require(config["enabled"] is True and type(config["trustedRoots"]) is dict, "registry-config-invalid")
        return cls(config["databasePath"], config["trustedRoots"], max_networks=config.get("maxNetworks", 256),
                   max_reports=config.get("maxReports", 8192), max_bytes=config.get("maxBytes", 64_000_000),
                   max_report_age_ms=config.get("maxReportAgeMs", 3 * DAY_MS), quorum_verifier=quorum_verifier,
                   page_cache_kib=config.get("pageCacheKiB", _DEFAULT_PAGE_CACHE))

    @contextmanager
    def transaction(self):
        with self.lock:
            require(not self.closed, "registry-unavailable", 503)
            try:
                self.db.execute("BEGIN IMMEDIATE")
                yield self.db
                self.db.commit()
            except sqlite3.Error as exc:
                self.db.rollback()
                code = "registry-storage-limit" if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL else "registry-storage-unavailable"
                raise RegistryError(code, 503) from exc
            except BaseException:
                self.db.rollback()
                raise

    def close(self):
        with self.lock:
            if not self.closed:
                self.closed = True
                self.db.close()

    def register(self, envelope):
        now = self.clock()
        body = descriptor(envelope, self.trusted_roots, now)
        authority = canonical(authority_identity(body["settlement"]))
        registration = "sha256:256:" + hashlib.sha256(canonical({"networkRootId": body["networkRootId"], "networkId": body["networkId"]}).encode()).hexdigest()
        encoded = canonical(envelope)
        with self.transaction() as db:
            previous = db.execute("SELECT * FROM registry_networks WHERE registration_id=?", (registration,)).fetchone()
            if previous:
                require(previous["ledger_id"] == body["ledgerId"], "registry-network-ledger-immutable", 409)
                previous_body = json.loads(previous["descriptor"])["body"]
                if body == previous_body:
                    return {"registrationId": registration, "ledgerId": body["ledgerId"], "revision": body["revision"], "duplicate": True, "trustSource": "root-approved"}
                require(body["revision"] > previous["revision"], "registry-descriptor-revision-conflict", 409)
            else:
                require(db.execute("SELECT count(*) FROM registry_networks").fetchone()[0] < self.max_networks, "registry-network-limit", 503)
            other = db.execute("SELECT authority FROM registry_networks WHERE ledger_id=? AND registration_id<>?", (body["ledgerId"], registration)).fetchall()
            require(all(row[0] == authority for row in other), "registry-ledger-authority-conflict", 409)
            db.execute("""INSERT INTO registry_networks VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(registration_id) DO UPDATE SET
                revision=excluded.revision,descriptor=excluded.descriptor,authority=excluded.authority,registered_at=excluded.registered_at""",
                (registration, body["networkRootId"], body["networkId"], body["ledgerId"], body["revision"], encoded, authority, now))
        return {"registrationId": registration, "ledgerId": body["ledgerId"], "revision": body["revision"], "duplicate": False, "trustSource": "root-approved"}

    def _approved(self, row, now):
        value = json.loads(row["descriptor"])
        return (self.trusted_roots.get(row["root_id"]) == value["signature"]["publicKeyHex"]
                and value["body"]["expiresAt"] > now)

    def submit_report(self, envelope):
        from settlement.quorum_wire import canonical_packet
        canonical_packet(envelope)
        require(type(envelope) is dict and type(envelope.get("body")) is dict, "registry-report-envelope-invalid")
        now = self.clock()
        body = report_body(envelope["body"], now)
        encoded, hashed = canonical_packet(envelope), report_digest(body)
        conflict = False
        with self.transaction() as db:
            candidates = db.execute("SELECT * FROM registry_networks WHERE ledger_id=?", (body["ledgerId"],)).fetchall()
            candidates = [row for row in candidates if self._approved(row, now)]
            require(candidates, "registry-report-network-unapproved-or-expired", 403)
            registered = candidates[0]
            settlement = json.loads(registered["descriptor"])["body"]["settlement"]
            if settlement["mode"] == "service":
                exact(envelope, {"body", "signerPublicKeyHex", "signatureHex"})
                require(envelope["signerPublicKeyHex"] == settlement["servicePublicKeyHex"], "registry-report-authority-mismatch", 403)
                verify_signed(body, envelope["signerPublicKeyHex"], envelope["signatureHex"], "particle-currency.supply-report.signature", REPORT_FORMAT)
                verification = "service-signature"
            else:
                require(self.quorum_verifier is not None, "registry-quorum-verifier-unavailable", 503)
                require(self.quorum_verifier(envelope, settlement, registered["ledger_id"]) is True, "registry-quorum-finality-invalid", 401)
                verification = "quorum-finality"
            previous = db.execute("SELECT digest FROM registry_reports WHERE ledger_id=? AND epoch=?", (body["ledgerId"], body["epoch"])).fetchone()
            if previous:
                if previous[0] != hashed:
                    db.execute("INSERT OR IGNORE INTO registry_conflicts VALUES (?,?,?,?,?)", (body["ledgerId"], body["epoch"], hashed, encoded, now))
                    conflict = True
                result = {"ledgerId": body["ledgerId"], "epoch": body["epoch"], "reportDigest": previous[0], "duplicate": not conflict,
                          "verification": verification, "trustSource": "root-approved"}
            else:
                require(db.execute("SELECT count(*) FROM registry_reports").fetchone()[0] < self.max_reports, "registry-report-limit", 503)
                db.execute("INSERT INTO registry_reports VALUES (?,?,?,?,?,?,?)", (body["ledgerId"], body["epoch"], hashed, encoded, registered["authority"], verification, now))
                result = {"ledgerId": body["ledgerId"], "epoch": body["epoch"], "reportDigest": hashed, "duplicate": False,
                          "verification": verification, "trustSource": "root-approved"}
        if conflict:
            raise RegistryError("registry-report-conflict", 409)
        return result

    def list_networks(self, offset=0, limit=50):
        integer(offset); integer(limit, 1, 100)
        now = self.clock()
        with self.lock:
            rows = self.db.execute("SELECT * FROM registry_networks ORDER BY registration_id LIMIT ? OFFSET ?", (limit + 1, offset)).fetchall()
        values = []
        for row in rows[:limit]:
            body = json.loads(row["descriptor"])["body"]
            values.append({"registrationId": row["registration_id"], "networkId": body["networkId"], "networkRootId": body["networkRootId"],
                           "ledgerId": body["ledgerId"], "label": body["label"], "revision": body["revision"], "settlementMode": body["settlement"]["mode"],
                           "expiresAt": body["expiresAt"], "trustSource": "root-approved", "verification": "descriptor-signature",
                           "status": "approved" if self._approved(row, now) else "unapproved-or-expired"})
        return {"networks": values, "nextOffset": offset + limit if len(rows) > limit else None}

    def get_network(self, registration_id):
        digest(registration_id)
        with self.lock:
            row = self.db.execute("SELECT * FROM registry_networks WHERE registration_id=?", (registration_id,)).fetchone()
        require(row is not None, "registry-network-not-found", 404)
        return {"descriptor": json.loads(row["descriptor"]), "trustSource": "root-approved", "verification": "descriptor-signature",
                "status": "approved" if self._approved(row, self.clock()) else "unapproved-or-expired"}

    def get_report(self, ledger_id, epoch):
        digest(ledger_id); integer(epoch)
        with self.lock:
            row = self.db.execute("SELECT * FROM registry_reports WHERE ledger_id=? AND epoch=?", (ledger_id, epoch)).fetchone()
            conflict = self.db.execute("SELECT alternate_digest FROM registry_conflicts WHERE ledger_id=? AND epoch=?", (ledger_id, epoch)).fetchone()
        require(row is not None, "registry-report-not-found", 404)
        return {"report": json.loads(row["envelope"]), "reportDigest": row["digest"], "verification": row["verification"],
                "trustSource": "root-approved", "conflict": conflict is not None, "stale": self.clock() - (epoch + 1) * DAY_MS > self.max_report_age_ms,
                "alternateDigest": conflict[0] if conflict else None}

    def aggregates(self, epoch=None):
        now = self.clock()
        epoch = now // DAY_MS - 1 if epoch is None else integer(epoch)
        require(epoch >= 0 and (epoch + 1) * DAY_MS <= now, "registry-report-period-invalid")
        with self.lock:
            networks = self.db.execute("SELECT * FROM registry_networks ORDER BY ledger_id,registration_id").fetchall()
            reports = {row["ledger_id"]: row for row in self.db.execute("SELECT * FROM registry_reports WHERE epoch=?", (epoch,))}
            conflicts = {row[0] for row in self.db.execute("SELECT ledger_id FROM registry_conflicts WHERE epoch=?", (epoch,))}
        ledgers = {}
        for network in networks:
            ledgers.setdefault(network["ledger_id"], []).append(network)
        evidence, assets, backing_claims, fx = [], [], [], []
        for ledger_id, registrations in ledgers.items():
            row = reports.get(ledger_id)
            approved = [value for value in registrations if self._approved(value, now)]
            stale = now - (epoch + 1) * DAY_MS > self.max_report_age_ms
            status = "conflict" if ledger_id in conflicts else "unapproved-or-expired" if not approved else "missing-report" if row is None else "stale" if stale else "verified"
            if status == "verified" and not any(value["authority"] == row["authority"] for value in approved):
                status = "authority-changed"
            evidence.append({"ledgerId": ledger_id, "registrationIds": [value["registration_id"] for value in registrations],
                             "status": status, "stale": stale, "conflict": ledger_id in conflicts, "trustSource": "root-approved",
                             "verification": row["verification"] if row else "unavailable", "reportDigest": row["digest"] if row else None})
            if status != "verified":
                continue
            report = json.loads(row["envelope"])["body"]
            for asset in report["assets"]:
                # An issuer's supply occurs once, regardless of network labels or replicas.
                assets.append({key: asset[key] for key in ("issuerLedgerId", "assetId", "symbol", "decimals", "supply", "spendable", "reserved", "created", "removed", "volume", "fees", "transactions")})
                if "backing" in asset:
                    claim = asset["backing"]
                    backing_claims.append({"asset": {"issuerLedgerId": asset["issuerLedgerId"], "assetId": asset["assetId"]},
                                           "underlying": claim["underlying"], "locked": claim["locked"], "represented": claim["represented"],
                                           "reportedProofStatus": claim["proofStatus"], "commitments": claim["commitments"],
                                           "verification": "collateral-not-independently-verified"})
            for trade in report.get("fx", []):
                fx.append({"ledgerId": ledger_id, **trade, "ratio": {"numerator": trade["quoteVolume"], "denominator": trade["baseVolume"], "units": "quote-base-units-per-base-base-unit"}})
        commitments = Counter(value for claim in backing_claims for value in claim["commitments"])
        for claim in backing_claims:
            claim["duplicateCommitment"] = any(commitments[value] > 1 for value in claim["commitments"])
        return {"format": "particle-network-aggregate-v1", "epoch": epoch, "periodStart": epoch * DAY_MS, "periodEnd": (epoch + 1) * DAY_MS,
                "ledgers": evidence, "assets": assets, "backingClaims": backing_claims, "fx": fx,
                "complete": bool(evidence) and all(value["status"] == "verified" for value in evidence),
                "accounting": "issuer-assets-separated; shared-ledgers-counted-once; backing-claims-not-added-to-underlying-supply"}


def create_network_registry_router():
    router = APIRouter(prefix="/api/network-registry/v1")

    async def call(request, method, *args):
        registry = getattr(request.app.state, "network_registry", None)
        if registry is None:
            return JSONResponse({"error": "registry-disabled"}, status_code=503)
        try:
            return await run_in_threadpool(getattr(registry, method), *args)
        except (RegistryError, SettlementError) as exc:
            return JSONResponse({"error": exc.code}, status_code=exc.status)
        except sqlite3.Error:
            return JSONResponse({"error": "registry-storage-unavailable"}, status_code=503)

    async def write(request, method):
        try:
            from settlement.quorum_wire import parse_packet, MAX_PACKET_BYTES
            maximum = MAX_PACKET_BYTES if method == "submit_report" else MAX_BODY_BYTES
            raw = bytearray()
            async for chunk in request.stream():
                require(len(raw) + len(chunk) <= maximum, "registry-request-too-large", 413)
                raw.extend(chunk)
            value = parse_packet(bytes(raw)) if method == "submit_report" else parse_json(bytes(raw))
        except (RegistryError, SettlementError) as exc:
            return JSONResponse({"error": exc.code}, status_code=exc.status)
        return await call(request, method, value)

    @router.post("/networks")
    async def register(request: Request):
        return await write(request, "register")

    @router.get("/networks")
    async def networks(request: Request, offset: int = 0, limit: int = 50):
        return await call(request, "list_networks", offset, limit)

    @router.get("/networks/{registration_id}")
    async def network(request: Request, registration_id: str):
        return await call(request, "get_network", registration_id)

    @router.post("/reports")
    async def submit(request: Request):
        return await write(request, "submit_report")

    @router.get("/reports/{ledger_id}/{epoch}")
    async def report(request: Request, ledger_id: str, epoch: int):
        return await call(request, "get_report", ledger_id, epoch)

    @router.get("/aggregates")
    async def aggregates(request: Request, epoch: int | None = None):
        return await call(request, "aggregates", epoch)

    return router
