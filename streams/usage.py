# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
How much the relay has carried today, kept so a restart does not reset it.

Three counts of bytes per day (UTC): for each Passport, for each client
address, and in total. They are held in memory and written to a small SQLite
file every few seconds and when the relay stops. At a start the file is read
back, so a limit reached before a restart is still reached after it.

Usage rows store a day, counter kind, subject and byte count. Rows older than
yesterday expire. Device removal cutoffs are separate and persist across days.

With no path the counts are in memory only, for tests.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

PASSPORT, ADDRESS, TOTAL = "passport", "address", "total"
SCHEMA = """
CREATE TABLE IF NOT EXISTS stream_usage_v1 (
    day TEXT NOT NULL,
    kind TEXT NOT NULL,
    who TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    PRIMARY KEY (day, kind, who)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stream_device_removals_v1 (
    passport TEXT NOT NULL, device TEXT NOT NULL, issuer TEXT NOT NULL, cutoff INTEGER NOT NULL,
    PRIMARY KEY(passport, device, issuer)
) WITHOUT ROWID;
"""


def today(now: float | None = None) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() if now is None else now))


class Usage:
    def __init__(self, path: Path | None = None, clock=time.time):
        self.path = path
        self.clock = clock
        self.day = today(clock())
        self.counts: dict[tuple[str, str], int] = {}
        self.dirty: set[tuple[str, str]] = set()
        self.database = None
        if path is not None:
            self.database = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
            self.database.execute("PRAGMA journal_mode=WAL")
            self.database.execute("PRAGMA synchronous=FULL")
            self.database.executescript(SCHEMA)
            for kind, who, count in self.database.execute("SELECT kind, who, bytes FROM stream_usage_v1 WHERE day = ?", (self.day,)):
                self.counts[(kind, who)] = int(count)

    def record_removal(self, passport, device, issuer, cutoff):
        db = self.database
        if db is None:
            raise RuntimeError("durable revocation storage unavailable")
        db.execute("BEGIN IMMEDIATE")
        try:
            key = (passport, device, issuer)
            row = db.execute("SELECT cutoff FROM stream_device_removals_v1 WHERE passport=? AND device=? AND issuer=?", key).fetchone()
            if row is None:
                if (db.execute("SELECT count(*) FROM stream_device_removals_v1 WHERE passport=?", (passport,)).fetchone()[0] >= 256
                        or db.execute("SELECT count(*) FROM stream_device_removals_v1").fetchone()[0] >= 16384):
                    raise RuntimeError("durable revocation capacity reached")
                db.execute("INSERT INTO stream_device_removals_v1 VALUES(?,?,?,?)", (*key, cutoff))
            elif cutoff > row[0]:
                db.execute("UPDATE stream_device_removals_v1 SET cutoff=? WHERE passport=? AND device=? AND issuer=?", (cutoff, *key))
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    def device_removed(self, passport, grant):
        if self.database is None:
            raise sqlite3.OperationalError("durable revocation storage unavailable")
        return self.database.execute(
            "SELECT 1 FROM stream_device_removals_v1 WHERE passport=? AND device=? AND issuer=? AND cutoff>=?",
            (passport, grant["deviceId"], grant["issuer"]["fingerprint"], grant["issuedAt"])).fetchone() is not None

    def _roll(self) -> None:
        """A new day: yesterday's counts are written and today's start at nothing."""
        day = today(self.clock())
        if day == self.day:
            return
        self.flush()
        self.day = day
        self.counts.clear()
        if self.database is not None:
            self.database.execute("DELETE FROM stream_usage_v1 WHERE day < ?", (today(self.clock() - 86_400),))

    def used(self, kind: str, who: str = "") -> int:
        self._roll()
        return self.counts.get((kind, who), 0)

    def add(self, passport: str, address: str, count: int) -> None:
        """Count bytes carried for a Passport from an address."""
        self._roll()
        for key in ((PASSPORT, passport), (ADDRESS, address), (TOTAL, "")):
            self.counts[key] = self.counts.get(key, 0) + count
            self.dirty.add(key)

    def flush(self) -> None:
        """Write what has changed since the last flush."""
        if self.database is None or not self.dirty:
            self.dirty.clear()
            return
        rows = [(self.day, kind, who, self.counts.get((kind, who), 0)) for kind, who in self.dirty]
        self.database.execute("BEGIN IMMEDIATE")
        try:
            self.database.executemany(
                "INSERT INTO stream_usage_v1 (day, kind, who, bytes) VALUES (?, ?, ?, ?) "
                "ON CONFLICT (day, kind, who) DO UPDATE SET bytes = excluded.bytes", rows)
            self.database.execute("COMMIT")
        except BaseException:
            if self.database.in_transaction:
                self.database.execute("ROLLBACK")
            raise
        self.dirty.clear()

    def close(self) -> None:
        try:
            self.flush()
        finally:
            if self.database is not None:
                self.database.close()
                self.database = None
