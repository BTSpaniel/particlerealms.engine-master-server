# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Publisher registry capacity and tombstone boundaries."""

from types import SimpleNamespace

import pytest

from app.game_service import (GamePublishers, PUBLISHER_CAPACITY, PUBLISHER_ORIGIN_CAPACITY,
                              PUBLISHER_RETENTION, PUBLISHER_TTL)
from app.network_registry import NetworkRegistry
from app.state_channel_relay_leases import RelayLeaseError


NOW = 2_000_000_000
ORIGIN = "https://example.com"
OPERATOR = "04" + "ff" * 64


def publisher_fixture(root="root-a"):
    registry = NetworkRegistry(":memory:", {})
    publishers = GamePublishers(SimpleNamespace(
        network_root_id=root,
        game_builtin_ids=(),
        game_operator_keys_json=f'["{OPERATOR}"]',
    ))
    publishers.open(registry)
    return registry, publishers


def key(number):
    return "04" + f"{number:0128x}"


def insert(registry, root, game, origin, subject, status, expires):
    registry.db.execute("INSERT INTO game_publishers_v1 VALUES (?,?,?,?,?,?)",
                        (root, game, origin, subject, status, expires))


def test_expired_and_revoked_history_does_not_consume_live_capacity():
    registry, publishers = publisher_fixture()
    try:
        for number in range(PUBLISHER_CAPACITY):
            insert(registry, "root-a", f"com.expired.game{number}", "https://expired.com", key(number + 1),
                   "community", NOW - 1)
            insert(registry, "root-a", f"com.revoked.game{number}", "https://revoked.com", key(number + 1),
                   "revoked", NOW + PUBLISHER_TTL)

        result = publishers.change("com.example.available", key(PUBLISHER_CAPACITY + 1),
                                   "registerPublisher", {"origin": ORIGIN}, NOW)

        assert result["status"] == "community"
        assert publishers.policy("com.example.available", NOW)["origin"] == ORIGIN
    finally:
        registry.close()


def test_aged_expired_rows_are_reclaimed_but_revocations_remain_tombstones():
    registry, publishers = publisher_fixture()
    try:
        insert(registry, "root-a", "com.example.expired", ORIGIN, key(1), "community",
               NOW - PUBLISHER_RETENTION)
        insert(registry, "root-a", "com.example.revoked", ORIGIN, key(2), "revoked",
               NOW - PUBLISHER_RETENTION)

        publishers.change("com.example.current", key(3), "registerPublisher", {"origin": ORIGIN}, NOW)

        assert registry.db.execute("SELECT 1 FROM game_publishers_v1 WHERE root=? AND game=?",
                                   ("root-a", "com.example.expired")).fetchone() is None
        assert registry.db.execute("SELECT status FROM game_publishers_v1 WHERE root=? AND game=?",
                                   ("root-a", "com.example.revoked")).fetchone()[0] == "revoked"
        with pytest.raises(RelayLeaseError, match="game-publisher-forbidden"):
            publishers.change("com.example.revoked", key(4), "registerPublisher", {"origin": ORIGIN}, NOW)
    finally:
        registry.close()


def test_operator_can_tombstone_an_aged_expired_publisher_before_cleanup():
    registry, publishers = publisher_fixture()
    try:
        insert(registry, "root-a", "com.example.expired", ORIGIN, key(1), "community",
               NOW - PUBLISHER_RETENTION)

        result = publishers.change("com.example.expired", OPERATOR, "revokePublisher", {}, NOW)

        assert result == {"status": "revoked", "gameId": "com.example.expired"}
        assert registry.db.execute("SELECT status FROM game_publishers_v1 WHERE root=? AND game=?",
                                   ("root-a", "com.example.expired")).fetchone()[0] == "revoked"
    finally:
        registry.close()


def test_verified_origin_quota_spans_regenerated_subjects():
    registry, publishers = publisher_fixture()
    try:
        for number in range(PUBLISHER_ORIGIN_CAPACITY):
            publishers.change(f"com.example.game{number}", key(number + 1), "registerPublisher",
                              {"origin": ORIGIN}, NOW)

        with pytest.raises(RelayLeaseError, match="game-publisher-limit"):
            publishers.change("com.example.one-too-many", key(PUBLISHER_ORIGIN_CAPACITY + 1),
                              "registerPublisher", {"origin": ORIGIN}, NOW)
    finally:
        registry.close()


def test_expired_reactivation_allocates_capacity_but_active_reviewed_renewal_does_not():
    registry, publishers = publisher_fixture()
    try:
        for number in range(PUBLISHER_ORIGIN_CAPACITY):
            insert(registry, "root-a", f"com.example.active{number}", ORIGIN, key(number + 1), "community",
                   NOW + PUBLISHER_TTL)
        insert(registry, "root-a", "com.example.expired", ORIGIN, key(100), "reviewed", NOW - 1)

        with pytest.raises(RelayLeaseError, match="game-publisher-limit"):
            publishers.change("com.example.expired", key(100), "registerPublisher", {"origin": ORIGIN}, NOW)

        registry.db.execute("UPDATE game_publishers_v1 SET status='reviewed' WHERE root=? AND game=?",
                            ("root-a", "com.example.active0"))
        renewed = publishers.change("com.example.active0", key(1), "registerPublisher", {"origin": ORIGIN}, NOW)
        assert renewed["status"] == "reviewed"
        assert renewed["expiresAt"] == NOW + PUBLISHER_TTL
    finally:
        registry.close()


def test_preexisting_over_quota_origin_cannot_perpetually_renew_every_row():
    registry, publishers = publisher_fixture()
    try:
        for number in range(PUBLISHER_ORIGIN_CAPACITY + 1):
            insert(registry, "root-a", f"com.example.active{number}", ORIGIN, key(number + 1), "community",
                   NOW + PUBLISHER_TTL)

        with pytest.raises(RelayLeaseError, match="game-publisher-limit"):
            publishers.change("com.example.active0", key(1), "registerPublisher", {"origin": ORIGIN}, NOW)
    finally:
        registry.close()


def test_other_network_roots_do_not_consume_local_publisher_capacity():
    registry, publishers = publisher_fixture()
    try:
        for number in range(PUBLISHER_CAPACITY):
            insert(registry, "root-b", f"com.other.game{number}", "https://other.com", key(number + 1),
                   "community", NOW + PUBLISHER_TTL)

        result = publishers.change("com.example.available", key(PUBLISHER_CAPACITY + 1),
                                   "registerPublisher", {"origin": ORIGIN}, NOW)
        assert result["status"] == "community"
    finally:
        registry.close()
