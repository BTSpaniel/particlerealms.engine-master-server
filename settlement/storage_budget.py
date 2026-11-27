# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bound the owned SQLite files before a writer begins; never erase ledger data.

This is a per-ledger production guard inside the deployment's aggregate budget,
not a replacement for project-wide storage admission or backup accounting.
"""
from contextlib import nullcontext
import os
from pathlib import Path
import shutil
import stat

from .contracts import require


RECOVERY_ACTIONS = frozenset({"wallet.operation", "compute.refund", "compute.cancel",
    "resources.refund", "resources.cancel", "exchange.cancel", "demand.closeBudget",
    "bridge.release", "bridge.burn", "bridge.reject", "swap.refund", "swap.claim"})


class LedgerStorageBudget:
    def __init__(self, path, limit_bytes=1500000000, recovery_reserve_bytes=134217728,
                 min_free_bytes=20000000000):
        self.path = Path(path)
        require(type(limit_bytes) is int and limit_bytes >= 1048576, "ledger-storage-limit-invalid")
        require(type(recovery_reserve_bytes) is int and 0 <= recovery_reserve_bytes < limit_bytes,
                "ledger-storage-reserve-invalid")
        require(type(min_free_bytes) is int and min_free_bytes >= 0, "ledger-free-space-invalid")
        self.limit_bytes, self.recovery_reserve_bytes = limit_bytes, recovery_reserve_bytes
        self.min_free_bytes = min_free_bytes
        self.phase_timer = None

    def measured_bytes(self):
        total = 0
        for path in (self.path, Path(str(self.path) + "-wal"), Path(str(self.path) + "-shm")):
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            require(stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
                    and not (getattr(info, "st_file_attributes", 0) & 0x400), "ledger-path-unsafe", 503)
            total += info.st_size
        return total

    def prepare(self, connection, recovery=False):
        # A pinned reader can prevent WAL truncation. Refuse another writer
        # instead of letting repeated updates grow an uncheckpointable WAL.
        with self.phase_timer("storageCheckpoint") if self.phase_timer else nullcontext():
            checkpoint = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        require(checkpoint is not None and checkpoint[0] == 0, "ledger-checkpoint-busy", 503)
        return self.admit_open(connection, recovery)

    def admit_open(self, connection, recovery=False):
        """Recheck a tighter allowance without checkpointing an active transaction.

        The caller already owns the writer lock and entered through prepare().
        This is used before an optional new tombstone in a recovery lookup.
        """
        require(type(recovery) is bool, "ledger-capacity-classification-invalid", 503)
        measured = self.measured_bytes()
        limit = self.limit_bytes if recovery else self.limit_bytes - self.recovery_reserve_bytes
        require(measured <= limit, "ledger-storage-capacity", 503)
        require(shutil.disk_usage(self.path.parent).free >= self.min_free_bytes, "ledger-free-space-reserve", 503)
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        page_count = connection.execute("PRAGMA page_count").fetchone()[0]
        # Reserve both the complete database and one full transaction's WAL,
        # including frame headers and SHM. No uncommitted cache spill is allowed.
        overhead = min(33554432, max(65536, limit // 32))
        pages = (limit - overhead) // (2 * page_size + 24)
        require(pages >= page_count and pages > 0, "ledger-storage-capacity", 503)
        actual = connection.execute(f"PRAGMA max_page_count={pages}").fetchone()[0]
        require(actual == pages, "ledger-page-limit-unavailable", 503)
        connection.execute("PRAGMA cache_spill=OFF")
        connection.execute("PRAGMA journal_size_limit=10485760")
        return measured
