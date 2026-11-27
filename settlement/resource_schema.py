# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Additive PRS migration. Existing v1 transactions and genesis bytes are untouched."""
from .migrations import Migration, ColumnSpec

PRS_MIGRATION = Migration(
    migration_id="0003_particle_resource_standard",
    description="Versioned resource assets, funded markets and delivery/retention evidence",
    statements=(
        "CREATE TABLE prs_assets (id TEXT PRIMARY KEY, manifest TEXT NOT NULL, initialization_id TEXT NOT NULL UNIQUE, initialization TEXT NOT NULL, supply INTEGER NOT NULL CHECK(supply>0), transaction_id TEXT NOT NULL)",
        "CREATE TABLE prs_exchange_offers (id TEXT PRIMARY KEY, owner TEXT NOT NULL, state TEXT NOT NULL, expires_at INTEGER NOT NULL, body TEXT NOT NULL, transaction_id TEXT NOT NULL)",
        "CREATE TABLE prs_exchange_quotes (id TEXT PRIMARY KEY, owner TEXT NOT NULL, state TEXT NOT NULL, expires_at INTEGER NOT NULL, body TEXT NOT NULL, transaction_id TEXT)",
        "CREATE TABLE prs_exchange_reservations (quote_id TEXT NOT NULL REFERENCES prs_exchange_quotes(id), offer_id TEXT NOT NULL REFERENCES prs_exchange_offers(id), amount INTEGER NOT NULL CHECK(amount>0), PRIMARY KEY(quote_id,offer_id))",
        "CREATE TABLE prs_resource_heartbeats (passport_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, body TEXT NOT NULL)",
        "CREATE TABLE prs_resource_offers (id TEXT PRIMARY KEY, owner TEXT NOT NULL, class_id TEXT NOT NULL, role TEXT NOT NULL, state TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, body TEXT NOT NULL)",
        "CREATE TABLE prs_resource_quotes (id TEXT PRIMARY KEY, owner TEXT NOT NULL, state TEXT NOT NULL, expires_at INTEGER NOT NULL, body TEXT NOT NULL, job_id TEXT UNIQUE REFERENCES currency_jobs(id))",
        "CREATE TABLE prs_capacity_reservations (quote_id TEXT NOT NULL REFERENCES prs_resource_quotes(id), offer_id TEXT NOT NULL REFERENCES prs_resource_offers(id), owner TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(quote_id,owner))",
        "CREATE TABLE prs_work_claims (owner TEXT NOT NULL, application_id TEXT NOT NULL, task_id TEXT NOT NULL, input_digest TEXT NOT NULL, job_id TEXT NOT NULL UNIQUE REFERENCES currency_jobs(id), PRIMARY KEY(owner,application_id,task_id,input_digest))",
        "CREATE TABLE prs_delivery_ranges (owner TEXT NOT NULL, application_id TEXT NOT NULL, delivery_id TEXT NOT NULL, chunk_id TEXT NOT NULL, range_start INTEGER NOT NULL, range_end INTEGER NOT NULL, job_id TEXT PRIMARY KEY REFERENCES currency_jobs(id), receipt TEXT)",
        "CREATE TABLE prs_storage_leases (job_id TEXT PRIMARY KEY REFERENCES currency_jobs(id), owner TEXT NOT NULL, lease_id TEXT NOT NULL, retain_until INTEGER NOT NULL, intermediate_at INTEGER NOT NULL, stage INTEGER NOT NULL, UNIQUE(owner,lease_id))",
        "CREATE TABLE prs_storage_challenges (id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES currency_jobs(id), stage INTEGER NOT NULL, body TEXT NOT NULL, response TEXT, UNIQUE(job_id,stage))",
        "CREATE INDEX prs_capacity_owner ON prs_capacity_reservations(owner)",
        "CREATE INDEX prs_exchange_active ON prs_exchange_offers(state,expires_at)",
        "CREATE INDEX prs_delivery_identity ON prs_delivery_ranges(owner,application_id,delivery_id)",
    ),
    required_columns={
        "prs_assets": {"id": ColumnSpec("TEXT", primary_key=True), "supply": ColumnSpec("INTEGER", not_null=True), "initialization": ColumnSpec("TEXT", not_null=True)},
        "prs_exchange_reservations": {"amount": ColumnSpec("INTEGER", not_null=True)},
        "prs_storage_leases": {"stage": ColumnSpec("INTEGER", not_null=True), "retain_until": ColumnSpec("INTEGER", not_null=True)},
    },
    required_unique_keys={
        "prs_assets": (("id",), ("initialization_id",)),
        "prs_exchange_reservations": (("quote_id", "offer_id"),),
        "prs_work_claims": (("owner", "application_id", "task_id", "input_digest"),),
        "prs_storage_challenges": (("job_id", "stage"),),
    },
    required_sql_fragments={"prs_assets": ("CHECK(supply>0)",), "prs_exchange_reservations": ("CHECK(amount>0)",)},
)


RUNNER_POLICY_MIGRATION = Migration(
    migration_id="0006_runner_policies",
    description="Owner-published sharing settings and pauses for linked installed runners",
    statements=(
        "CREATE TABLE prs_runner_policies (passport_id TEXT NOT NULL, device_id TEXT NOT NULL, sequence INTEGER NOT NULL CHECK(sequence>0), body TEXT NOT NULL, PRIMARY KEY(passport_id,device_id))",
    ),
    required_columns={"prs_runner_policies": {"sequence": ColumnSpec("INTEGER", not_null=True), "body": ColumnSpec("TEXT", not_null=True)}},
    required_unique_keys={"prs_runner_policies": (("passport_id", "device_id"),)},
)


LEASE_TRANSFER_MIGRATION = Migration(
    migration_id="0007_storage_lease_transfers",
    description="Bounded staging for large storage leases moving between requesters and installed runners",
    statements=(
        "CREATE TABLE prs_lease_transfers (job_id TEXT PRIMARY KEY REFERENCES currency_jobs(id), uploaded INTEGER NOT NULL, delivered INTEGER NOT NULL)",
        "CREATE TABLE prs_lease_staging (job_id TEXT NOT NULL REFERENCES currency_jobs(id), chunk_index INTEGER NOT NULL, direction TEXT NOT NULL CHECK(direction IN ('to-host','to-owner')), bytes BLOB NOT NULL, proof TEXT NOT NULL, staged_at INTEGER NOT NULL, PRIMARY KEY(job_id,chunk_index,direction))",
        "CREATE TABLE prs_lease_retrievals (job_id TEXT NOT NULL REFERENCES currency_jobs(id), chunk_index INTEGER NOT NULL, requested_at INTEGER NOT NULL, PRIMARY KEY(job_id,chunk_index))",
    ),
    required_columns={"prs_lease_staging": {"bytes": ColumnSpec("BLOB", not_null=True)}},
    required_unique_keys={"prs_lease_staging": (("job_id", "chunk_index", "direction"),), "prs_lease_retrievals": (("job_id", "chunk_index"),)},
)


SUPPLY_MIGRATION = Migration(
    migration_id="0008_supply_reports",
    description="Signed daily money reports and an explicit record of every mint and burn",
    statements=(
        "CREATE TABLE currency_supply_reports (epoch INTEGER PRIMARY KEY, body TEXT NOT NULL, leaves TEXT NOT NULL)",
        "CREATE TABLE currency_supply_changes (transaction_id TEXT NOT NULL REFERENCES currency_transactions(transaction_id), asset TEXT NOT NULL, minted INTEGER NOT NULL CHECK(minted>=0), burned INTEGER NOT NULL CHECK(burned>=0), created_at INTEGER NOT NULL, PRIMARY KEY(transaction_id,asset))",
    ),
    required_columns={"currency_supply_changes": {"minted": ColumnSpec("INTEGER", not_null=True), "burned": ColumnSpec("INTEGER", not_null=True)}},
)
