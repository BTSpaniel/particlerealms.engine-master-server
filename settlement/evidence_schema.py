# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Additive sealed replay evidence; accepted legacy assignments are untouched."""
from .migrations import Migration, ColumnSpec

EVIDENCE_MIGRATION = Migration(
    migration_id="0005_particle_evidence_guard",
    description="Epoch-bound private replay commitments and unpredictable checkpoint challenges",
    statements=(
        "CREATE TABLE currency_replay_commits (job_id TEXT NOT NULL REFERENCES currency_jobs(id), epoch TEXT NOT NULL, passport_id TEXT NOT NULL, operator_id TEXT NOT NULL, commitment_digest TEXT NOT NULL, request_digest TEXT NOT NULL, committed_at INTEGER NOT NULL, reveal TEXT, PRIMARY KEY(job_id,epoch,passport_id), UNIQUE(job_id,epoch,operator_id))",
        "CREATE TABLE currency_replay_challenges (job_id TEXT NOT NULL REFERENCES currency_jobs(id), epoch TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(job_id,epoch))",
    ),
    required_columns={
        "currency_replay_commits": {"commitment_digest": ColumnSpec("TEXT", not_null=True), "reveal": ColumnSpec("TEXT")},
        "currency_replay_challenges": {"body": ColumnSpec("TEXT", not_null=True)},
    },
    required_unique_keys={
        "currency_replay_commits": (("job_id", "epoch", "passport_id"), ("job_id", "epoch", "operator_id")),
        "currency_replay_challenges": (("job_id", "epoch"),),
    },
)
