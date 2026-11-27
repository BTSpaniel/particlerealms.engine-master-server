# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
Ordered, checksummed SQLite schema migrations for the settlement ledger: the
server/database/migrations.py runner, ported to blocking sqlite3.

The migration runner is deliberately small and uses only the standard
library's ``sqlite3``. Migrations are append-only: changing an applied migration is
reported as drift instead of silently relabelling the database.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, Mapping, Sequence, Tuple

import sqlite3

logger = logging.getLogger(__name__)


class MigrationError(RuntimeError):
    """Base class for database migration failures."""


class SchemaDriftError(MigrationError):
    """The live schema or migration history differs from the known schema."""


class DatabaseSchemaTooNewError(MigrationError):
    """The database contains migrations this application cannot read."""


@dataclass(frozen=True)
class ColumnSpec:
    """Column contract used to detect type, nullability, default, and PK drift."""

    declared_type: str
    primary_key: bool = False
    not_null: bool = False
    default_sql: str | None = None


@dataclass(frozen=True)
class IndexSpec:
    """Named index contract, including order-sensitive indexed columns."""

    table: str
    columns: Tuple[str, ...]
    unique: bool = False


@dataclass(frozen=True)
class ForeignKeySpec:
    """One SQLite foreign-key edge as reported by PRAGMA foreign_key_list."""

    from_column: str
    target_table: str
    target_column: str
    on_update: str = "NO ACTION"
    on_delete: str = "NO ACTION"
    match: str = "NONE"


@dataclass(frozen=True)
class Migration:
    """One immutable, transactional schema migration."""

    migration_id: str
    description: str
    statements: Tuple[str, ...]
    required_columns: Mapping[str, Mapping[str, ColumnSpec]] = field(
        default_factory=dict
    )
    required_indexes: Mapping[str, IndexSpec] = field(default_factory=dict)
    required_unique_keys: Mapping[str, Tuple[Tuple[str, ...], ...]] = field(
        default_factory=dict
    )
    required_foreign_keys: Mapping[str, Tuple[ForeignKeySpec, ...]] = field(
        default_factory=dict
    )
    required_sql_fragments: Mapping[str, Tuple[str, ...]] = field(
        default_factory=dict
    )

    @property
    def checksum(self) -> str:
        payload = {
            "id": self.migration_id,
            "description": self.description,
            "statements": self.statements,
            "required_columns": {
                table: {
                    name: {
                        "declared_type": spec.declared_type,
                        "primary_key": spec.primary_key,
                        "not_null": spec.not_null,
                        "default_sql": spec.default_sql,
                    }
                    for name, spec in sorted(columns.items())
                }
                for table, columns in sorted(self.required_columns.items())
            },
            "required_indexes": {
                name: {
                    "table": spec.table,
                    "columns": spec.columns,
                    "unique": spec.unique,
                }
                for name, spec in sorted(self.required_indexes.items())
            },
            "required_unique_keys": {
                table: sorted(keys)
                for table, keys in sorted(self.required_unique_keys.items())
            },
            "required_foreign_keys": {
                table: [
                    {
                        "from_column": spec.from_column,
                        "target_table": spec.target_table,
                        "target_column": spec.target_column,
                        "on_update": spec.on_update,
                        "on_delete": spec.on_delete,
                        "match": spec.match,
                    }
                    for spec in specs
                ]
                for table, specs in sorted(self.required_foreign_keys.items())
            },
            "required_sql_fragments": {
                table: sorted(fragments)
                for table, fragments in sorted(self.required_sql_fragments.items())
            },
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


_MIGRATION_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS _schema_migrations (
    migration_id TEXT PRIMARY KEY,
    sequence INTEGER NOT NULL UNIQUE,
    description TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0)
)
"""

_MIGRATION_TABLE_COLUMNS = {
    "migration_id": ColumnSpec("TEXT", primary_key=True),
    "sequence": ColumnSpec("INTEGER", not_null=True),
    "description": ColumnSpec("TEXT", not_null=True),
    "checksum": ColumnSpec("TEXT", not_null=True),
    "applied_at": ColumnSpec(
        "TEXT", not_null=True, default_sql="CURRENT_TIMESTAMP"
    ),
    "duration_ms": ColumnSpec("INTEGER", not_null=True),
}
_MIGRATION_TABLE_UNIQUE_KEYS = (("sequence",),)
_MIGRATION_TABLE_SQL_FRAGMENTS = ("check (duration_ms >= 0)",)


def _table_columns(
    connection: sqlite3.Connection, table: str
) -> Dict[str, ColumnSpec]:
    escaped = table.replace('"', '""')
    cursor = connection.execute(f'PRAGMA table_info("{escaped}")')
    rows = cursor.fetchall()
    return {
        str(row[1]): ColumnSpec(
            declared_type=str(row[2]).upper(),
            primary_key=bool(row[5]),
            not_null=bool(row[3]),
            default_sql=None if row[4] is None else str(row[4]),
        )
        for row in rows
    }


def _quoted_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _index_contract(
    connection: sqlite3.Connection, table: str, index_name: str
) -> IndexSpec | None:
    cursor = connection.execute(
        f"PRAGMA index_list({_quoted_identifier(table)})"
    )
    row = next(
        (item for item in cursor.fetchall() if str(item[1]) == index_name),
        None,
    )
    if row is None:
        return None
    column_cursor = connection.execute(
        f"PRAGMA index_info({_quoted_identifier(index_name)})"
    )
    columns = tuple(str(item[2]) for item in column_cursor.fetchall())
    return IndexSpec(table=table, columns=columns, unique=bool(row[2]))


def _unique_keys(
    connection: sqlite3.Connection, table: str
) -> set[Tuple[str, ...]]:
    cursor = connection.execute(
        f"PRAGMA index_list({_quoted_identifier(table)})"
    )
    keys: set[Tuple[str, ...]] = set()
    for row in cursor.fetchall():
        if not bool(row[2]):
            continue
        column_cursor = connection.execute(
            f"PRAGMA index_info({_quoted_identifier(str(row[1]))})"
        )
        columns = tuple(str(item[2]) for item in column_cursor.fetchall())
        if columns:
            keys.add(columns)
    return keys


def _foreign_keys(
    connection: sqlite3.Connection, table: str
) -> set[ForeignKeySpec]:
    cursor = connection.execute(
        f"PRAGMA foreign_key_list({_quoted_identifier(table)})"
    )
    return {
        ForeignKeySpec(
            from_column=str(row[3]),
            target_table=str(row[2]),
            target_column=str(row[4]),
            on_update=str(row[5]).upper(),
            on_delete=str(row[6]).upper(),
            match=str(row[7]).upper(),
        )
        for row in cursor.fetchall()
    }


def _normalize_sql(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip().lower()


def _table_sql(connection: sqlite3.Connection, table: str) -> str:
    cursor = connection.execute(
        "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = ?",
        (table,),
    )
    row = cursor.fetchone()
    return "" if row is None or row[0] is None else _normalize_sql(str(row[0]))


def _verify_columns(
    connection: sqlite3.Connection,
    required: Mapping[str, Mapping[str, ColumnSpec]],
) -> None:
    for table, expected_columns in required.items():
        actual_columns = _table_columns(connection, table)
        if not actual_columns:
            raise SchemaDriftError(f"Required table is missing: {table}")

        for column_name, expected in expected_columns.items():
            actual = actual_columns.get(column_name)
            if actual is None:
                raise SchemaDriftError(
                    f"Required column is missing: {table}.{column_name}"
                )
            if actual.declared_type != expected.declared_type:
                raise SchemaDriftError(
                    f"Column type drift for {table}.{column_name}: "
                    f"expected {expected.declared_type}, got {actual.declared_type or '<none>'}"
                )
            if actual.primary_key != expected.primary_key:
                raise SchemaDriftError(
                    f"Primary-key drift for {table}.{column_name}: "
                    f"expected {expected.primary_key}, got {actual.primary_key}"
                )
            if actual.not_null != expected.not_null:
                raise SchemaDriftError(
                    f"NOT NULL drift for {table}.{column_name}: "
                    f"expected {expected.not_null}, got {actual.not_null}"
                )
            if actual.default_sql != expected.default_sql:
                raise SchemaDriftError(
                    f"Default drift for {table}.{column_name}: "
                    f"expected {expected.default_sql!r}, got {actual.default_sql!r}"
                )


def _preflight_existing_tables(
    connection: sqlite3.Connection,
    required: Mapping[str, Mapping[str, ColumnSpec]],
) -> None:
    """Validate existing tables before CREATE INDEX can mask useful drift errors."""
    for table, expected_columns in required.items():
        if _table_columns(connection, table):
            _verify_columns(connection, {table: expected_columns})


def _verify_migration(
    connection: sqlite3.Connection, migration: Migration
) -> None:
    _verify_columns(connection, migration.required_columns)
    for name, expected in migration.required_indexes.items():
        actual = _index_contract(connection, expected.table, name)
        if actual is None:
            raise SchemaDriftError(f"Required index is missing: {name}")
        if actual != expected:
            raise SchemaDriftError(
                f"Index drift for {name}: expected {expected}, got {actual}"
            )
    for table, required_keys in migration.required_unique_keys.items():
        actual_keys = _unique_keys(connection, table)
        for required_key in required_keys:
            if tuple(required_key) not in actual_keys:
                raise SchemaDriftError(
                    f"Unique constraint drift for {table}{tuple(required_key)}"
                )
    for table, required_foreign_keys in migration.required_foreign_keys.items():
        actual_foreign_keys = _foreign_keys(connection, table)
        for required_foreign_key in required_foreign_keys:
            if required_foreign_key not in actual_foreign_keys:
                raise SchemaDriftError(
                    f"Foreign-key drift for {table}.{required_foreign_key.from_column}"
                )
    for table, fragments in migration.required_sql_fragments.items():
        sql = _table_sql(connection, table)
        for fragment in fragments:
            normalized_fragment = _normalize_sql(fragment)
            if normalized_fragment not in sql:
                raise SchemaDriftError(
                    f"Constraint drift for {table}: missing {fragment}"
                )


def _validate_migration_definitions(migrations: Sequence[Migration]) -> None:
    if not migrations:
        raise MigrationError("At least one migration must be registered")

    ids = [migration.migration_id for migration in migrations]
    if ids != sorted(ids):
        raise MigrationError("Migration IDs must be in ascending lexical order")
    if len(ids) != len(set(ids)):
        raise MigrationError("Migration IDs must be unique")
    for migration in migrations:
        if not migration.statements:
            raise MigrationError(
                f"Migration {migration.migration_id} contains no statements"
            )
        for index_name, spec in migration.required_indexes.items():
            if not index_name or not spec.columns or spec.table not in migration.required_columns:
                raise MigrationError(
                    f"Migration {migration.migration_id} has an invalid index contract: {index_name}"
                )


def apply_migrations(
    connection: sqlite3.Connection,
    migrations: Sequence[Migration],
) -> Dict[str, object]:
    """Apply all pending migrations atomically and return schema status."""

    _validate_migration_definitions(migrations)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute(_MIGRATION_TABLE_SQL)
    connection.commit()
    _verify_columns(
        connection, {"_schema_migrations": _MIGRATION_TABLE_COLUMNS}
    )
    migration_unique_keys = _unique_keys(connection, "_schema_migrations")
    for required_key in _MIGRATION_TABLE_UNIQUE_KEYS:
        if required_key not in migration_unique_keys:
            raise SchemaDriftError(
                f"Unique constraint drift for _schema_migrations{required_key}"
            )
    migration_table_sql = _table_sql(connection, "_schema_migrations")
    for fragment in _MIGRATION_TABLE_SQL_FRAGMENTS:
        if _normalize_sql(fragment) not in migration_table_sql:
            raise SchemaDriftError(
                f"Constraint drift for _schema_migrations: missing {fragment}"
            )

    connection.execute("BEGIN IMMEDIATE")
    try:
        cursor = connection.execute(
            """
            SELECT migration_id, sequence, checksum
            FROM _schema_migrations
            ORDER BY sequence
            """
        )
        applied_rows = cursor.fetchall()
        known_by_id = {migration.migration_id: migration for migration in migrations}

        for row in applied_rows:
            migration_id = str(row[0])
            if migration_id not in known_by_id:
                raise DatabaseSchemaTooNewError(
                    f"Database migration {migration_id} is unknown to this application"
                )

        applied_ids = [str(row[0]) for row in applied_rows]
        expected_prefix = [
            migration.migration_id for migration in migrations[: len(applied_ids)]
        ]
        if applied_ids != expected_prefix:
            raise SchemaDriftError(
                "Migration history is not a contiguous prefix: "
                f"expected {expected_prefix}, got {applied_ids}"
            )

        for expected_sequence, row in enumerate(applied_rows, start=1):
            migration_id = str(row[0])
            stored_sequence = int(row[1])
            stored_checksum = str(row[2])
            migration = known_by_id[migration_id]
            if stored_sequence != expected_sequence:
                raise SchemaDriftError(
                    f"Migration {migration_id} has sequence {stored_sequence}; "
                    f"expected {expected_sequence}"
                )
            if stored_checksum != migration.checksum:
                raise SchemaDriftError(
                    f"Checksum drift detected for migration {migration_id}"
                )

        applied_count = len(applied_rows)
        for sequence, migration in enumerate(
            migrations[applied_count:], start=applied_count + 1
        ):
            started = time.perf_counter()
            logger.info(
                "Applying database migration %s (%s)",
                migration.migration_id,
                migration.description,
            )
            _preflight_existing_tables(
                connection, migration.required_columns
            )
            for statement in migration.statements:
                connection.execute(statement)
            _verify_migration(connection, migration)
            duration_ms = max(0, round((time.perf_counter() - started) * 1000))
            connection.execute(
                """
                INSERT INTO _schema_migrations (
                    migration_id, sequence, description, checksum, duration_ms
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    migration.migration_id,
                    sequence,
                    migration.description,
                    migration.checksum,
                    duration_ms,
                ),
            )
            logger.info(
                "Applied database migration %s in %d ms",
                migration.migration_id,
                duration_ms,
            )

        for migration in migrations:
            _verify_migration(connection, migration)
        connection.commit()
    except Exception:
        connection.rollback()
        logger.exception("Database schema migration failed")
        raise

    return {
        "current": migrations[-1].migration_id,
        "latest": migrations[-1].migration_id,
        "applied": len(migrations),
        "pending": 0,
        "drift": False,
    }


def migration_checksums(
    migrations: Iterable[Migration],
) -> Dict[str, str]:
    """Return immutable checksums for release diagnostics and tests."""

    return {
        migration.migration_id: migration.checksum for migration in migrations
    }
