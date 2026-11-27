# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bounded observational replay; payment/recovery receipts remain durable."""
from collections import OrderedDict
import json

from .contracts import canonical, require


# Deliberately enumerate handlers: wallet.operation and supply/proof generation
# can write recovery/report records and must never be added by a prefix rule.
OBSERVATIONAL_ACTIONS = frozenset({
    "wallet.snapshot", "wallet.activity", "wallet.events", "wallet.issuance",
    "wallet.paymentRequestCode", "compute.status", "compute.assignments",
    "compute.hosts", "exchange.status", "demand.status", "swap.status",
    "network.pricing.current", "resources.catalog", "entity.status", "entity.history",
})

# This controls only the query's own nonce. wallet.operation can still create an
# original expired-request tombstone after separate ordinary-storage admission.
TRANSIENT_REQUEST_ACTIONS = OBSERVATIONAL_ACTIONS | {"wallet.operation"}


class ReadReplayCache:
    """Called under the service request lock; expired entries are never replayed."""

    def __init__(self, max_bytes=4194304, max_entries=1024):
        require(type(max_bytes) is int and max_bytes > 0, "read-cache-budget-invalid")
        require(type(max_entries) is int and max_entries > 0, "read-cache-count-invalid")
        self.max_bytes, self.max_entries = max_bytes, max_entries
        self.entries = OrderedDict()
        self.retained_bytes = 0
        # Eviction can leave this earlier than the next live deadline.
        self._earliest_expiry = None

    def prune(self, now):
        if self._earliest_expiry is None or now < self._earliest_expiry:
            return
        self._earliest_expiry = None
        for key, entry in tuple(self.entries.items()):
            if now >= entry[1]:
                self.retained_bytes -= self.entries.pop(key)[3]
            elif self._earliest_expiry is None or entry[1] < self._earliest_expiry:
                self._earliest_expiry = entry[1]

    def get(self, owner, request_id, digest, now):
        self.prune(now)
        key = owner, request_id
        entry = self.entries.get(key)
        if entry is None:
            return None
        require(entry[0] == digest, "request-id-conflict", 409)
        self.entries.move_to_end(key)
        return json.loads(entry[2])

    def put(self, owner, request_id, digest, expires_at, result, now):
        self.prune(now)
        encoded = canonical(result)
        # Budget string/container overhead conservatively, not only UTF-8 bytes.
        size = 4 * len(encoded.encode("utf-8")) + 4 * (len(owner) + len(request_id) + len(digest)) + 512
        if size > self.max_bytes or expires_at <= now:
            return
        key = owner, request_id
        old = self.entries.pop(key, None)
        if old is not None:
            self.retained_bytes -= old[3]
        while self.entries and (len(self.entries) >= self.max_entries or self.retained_bytes + size > self.max_bytes):
            self.retained_bytes -= self.entries.popitem(last=False)[1][3]
        self.entries[key] = digest, expires_at, encoded, size
        self.retained_bytes += size
        if self._earliest_expiry is None or expires_at < self._earliest_expiry:
            self._earliest_expiry = expires_at
