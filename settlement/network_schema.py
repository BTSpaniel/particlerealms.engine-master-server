# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Additive network economics and cross-ledger recovery records."""
from .migrations import Migration

NETWORK_MIGRATION = Migration(
    migration_id="0011_network_economics",
    description="Ledger-scoped pricing, fees and cross-ledger escrow recovery",
    statements=(
        "CREATE TABLE currency_pricing_policy (revision INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE, body TEXT NOT NULL)",
        "CREATE TABLE currency_fee_payments (transaction_id TEXT NOT NULL REFERENCES currency_transactions(transaction_id), position INTEGER NOT NULL, asset TEXT NOT NULL, recipient TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount>0), PRIMARY KEY(transaction_id,position))",
        "CREATE TABLE currency_swap_locks (id TEXT PRIMARY KEY, owner TEXT NOT NULL, recipient TEXT NOT NULL, asset TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount>0), hashlock TEXT NOT NULL, expires_at INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('locked','claimed','refunded')), body TEXT NOT NULL, transaction_id TEXT NOT NULL, resolution_id TEXT)",
        "CREATE TABLE currency_bridge_locks (id TEXT PRIMARY KEY, bridge_id TEXT NOT NULL, owner TEXT NOT NULL, recipient TEXT NOT NULL, asset TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount>0), remaining INTEGER NOT NULL CHECK(remaining>=0), body TEXT NOT NULL, transaction_id TEXT NOT NULL)",
        "CREATE TABLE currency_bridge_claims (remote_ledger TEXT NOT NULL, event_id TEXT NOT NULL, bridge_id TEXT NOT NULL, kind TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount>=0), burned INTEGER NOT NULL DEFAULT 0 CHECK(burned>=0 AND burned<=amount), body TEXT NOT NULL, transaction_id TEXT, PRIMARY KEY(remote_ledger,event_id))",
        "CREATE TABLE currency_bridge_proofs (id TEXT PRIMARY KEY, bridge_id TEXT NOT NULL, lock_id TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL, created_at INTEGER NOT NULL)",
        "CREATE INDEX currency_bridge_proofs_lock ON currency_bridge_proofs(bridge_id,lock_id,kind)",
        "CREATE TABLE currency_backed_assets (id TEXT PRIMARY KEY, manifest TEXT NOT NULL, policy TEXT NOT NULL, created_at INTEGER NOT NULL)",
        "CREATE TABLE currency_network_reports (epoch INTEGER NOT NULL, version INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY(epoch,version))",
    ),
)

NETWORK_ALIAS_MIGRATION = Migration(
    migration_id="0012_network_aliases",
    description="Explicit shared-ledger network approvals and independent pricing histories",
    statements=(
        "CREATE TABLE currency_network_alias_history (network_id TEXT PRIMARY KEY)",
        "CREATE TABLE currency_network_pricing_policy (network_id TEXT NOT NULL, revision INTEGER NOT NULL, digest TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(network_id,revision))",
    ),
)
