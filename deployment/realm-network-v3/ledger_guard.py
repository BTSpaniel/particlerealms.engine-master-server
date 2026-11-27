# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Consistent ledger snapshots and fail-closed, non-destructive rollback checks."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys

from apply_env_delta import _parse


def regular_path(path: Path, *, must_exist: bool = True) -> Path:
    if not path.is_absolute():
        raise ValueError("ledger paths must be absolute")
    for part in (path, *path.parents):
        if part.is_symlink():
            raise ValueError("linked ledger paths are forbidden")
    if must_exist and not path.is_file():
        raise ValueError("required regular ledger file is missing")
    return path


def configured_database(environment: Path) -> Path | None:
    values, _ = _parse(regular_path(environment).read_text(encoding="utf-8").splitlines(keepends=True))
    if any(values.get(name) for name in ("PARTICLE_QUORUM_CONFIG_FILE", "PARTICLE_QUORUM_NODE_CONFIG_FILE")):
        raise ValueError(
            "quorum gateway or validator upgrades require a separate coordinated procedure; "
            "this service-ledger guard cannot establish validator or Comet state safety"
        )
    configured = values.get("PARTICLE_SETTLEMENT_CONFIG_FILE", "")
    if not configured:
        return None
    config = json.loads(regular_path(Path(configured)).read_text(encoding="utf-8"))
    if config.get("enabled") is not True:
        return None
    path = regular_path(Path(config["databasePath"]), must_exist=False)
    if path.parent != Path("/var/lib/particle-masterserver"):
        raise ValueError("ledger must remain directly within the service state directory")
    return path


def database_fingerprint(path: Path) -> str:
    """Hash logical SQLite content, including migration history, without writes."""
    regular_path(path)
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")
        if connection.execute("PRAGMA quick_check").fetchone() != ("ok",):
            raise ValueError("ledger integrity verification failed")
        digest = hashlib.sha256()
        for statement in connection.iterdump():
            digest.update(statement.encode("utf-8"))
            digest.update(b"\n")
        return digest.hexdigest()
    finally:
        connection.close()


def snapshot(environment: Path, output: Path) -> None:
    regular_path(output, must_exist=False)
    if output.exists():
        raise FileExistsError("ledger snapshot manifest already exists")
    database = configured_database(environment)
    record = {"format": "particle-ledger-backup/1", "database": str(database) if database else None, "existed": False}
    if database is not None and database.exists():
        backup = output.with_suffix(".sqlite3")
        regular_path(backup, must_exist=False)
        descriptor = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
        source = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
        target = sqlite3.connect(backup)
        try:
            source.backup(target)
        finally:
            target.close()
            source.close()
        fingerprint = database_fingerprint(backup)
        if fingerprint != database_fingerprint(database):
            raise ValueError("ledger changed during backup; stop every ledger writer before cutover")
        record.update(existed=True, backup=str(backup), fingerprint=fingerprint)
    descriptor = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(record, handle, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())


def assert_unchanged(environment: Path, manifest: Path) -> None:
    record = json.loads(regular_path(manifest).read_text(encoding="utf-8"))
    if record.get("format") != "particle-ledger-backup/1":
        raise ValueError("unsupported ledger snapshot manifest")
    active = configured_database(environment)
    recorded = Path(record["database"]) if record.get("database") else None
    if active != recorded:
        raise ValueError("ledger authority configuration changed; automatic rollback is forbidden")
    if record.get("existed"):
        if active is None or database_fingerprint(active) != record.get("fingerprint"):
            raise ValueError("ledger changed or migrated; preserve current state and repair forward or reconcile explicitly")
        backup = regular_path(Path(record["backup"]))
        if database_fingerprint(backup) != record.get("fingerprint"):
            raise ValueError("rollback snapshot integrity verification failed")
    elif active is not None and active.exists():
        raise ValueError("a new ledger exists; automatic rollback is forbidden")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("snapshot", "assert-unchanged"))
    parser.add_argument("--environment", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.operation == "snapshot":
            snapshot(args.environment, args.manifest)
        else:
            assert_unchanged(args.environment, args.manifest)
    except (OSError, ValueError, sqlite3.Error, KeyError) as error:
        print(f"Ledger guard: FAIL: {error}", file=sys.stderr)
        return 1
    print(f"Ledger guard: {args.operation}: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
