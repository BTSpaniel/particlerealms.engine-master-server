# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bounded memoization of successful P-256/SHA256 signature mathematics only.

No claims, trust policy, timestamps or authorization decisions are retained.
Callers must apply their current policy on every request, including cache hits.
The digest key is equivalent to the SHA256 digest verified by ECDSA; the raw
public key and raw signature are also part of the immutable cache key.

The retained ceiling includes rounded Python object sizes, the actual mapping
allocation and conservative fixed lock/object overhead. Canonical message bytes
belong to the caller. A candidate key, concurrent miss verification and a
temporary dictionary resize may allocate above that retained ceiling; eviction
finishes under the lock before an operation returns or exposes cache statistics.
"""
from __future__ import annotations

from collections import OrderedDict
import hashlib
import sys
import threading


MAX_ENTRIES = 4096
MAX_RETAINED_BYTES = 1_048_576
MAX_OBSERVATIONS = 2**53 - 1


def _owned_size(value) -> int:
    """Round owned objects up to allocator-sized units; sharing is overcounted."""
    return (sys.getsizeof(value) + 15) & ~15


class VerifiedSignatureCache:
    """Thread-safe success-only LRU; cryptographic work never holds its lock."""

    __slots__ = ("_entries", "_lock", "_entry_bytes", "_fixed_bytes", "_max_entries", "_max_bytes",
                 "_hits", "_misses", "_evictions")

    def __init__(self, *, max_entries=MAX_ENTRIES, max_bytes=MAX_RETAINED_BYTES):
        if (type(max_entries) is not int or not 1 <= max_entries <= MAX_ENTRIES
                or type(max_bytes) is not int or not 256 <= max_bytes <= MAX_RETAINED_BYTES):
            raise ValueError("Signature cache limits exceed their fixed bounds")
        self._entries = OrderedDict()
        self._lock = threading.Lock()
        self._entry_bytes = 0
        self._max_entries, self._max_bytes = max_entries, max_bytes
        self._hits = self._misses = self._evictions = 0
        # Count bounded metric integers and native lock overhead at their maximum size.
        self._fixed_bytes = (_owned_size(self) + _owned_size(self._lock) + 4 * _owned_size(0)
                             + 3 * _owned_size(MAX_OBSERVATIONS) + 128)
        if self._retained_locked() > max_bytes:
            raise ValueError("Signature cache byte limit cannot hold its empty bookkeeping")

    def _retained_locked(self) -> int:
        return self._fixed_bytes + self._entry_bytes + _owned_size(self._entries)

    def _evict_locked(self) -> None:
        _, charge = self._entries.popitem(last=False)
        self._entry_bytes -= charge
        self._evictions = min(self._evictions + 1, MAX_OBSERVATIONS)
        if not self._entries:
            # popitem alone can retain an oversized dictionary index allocation.
            self._entries.clear()

    def info(self) -> dict:
        with self._lock:
            return {"entries": len(self._entries), "retainedBytes": self._retained_locked(),
                    "maxEntries": self._max_entries, "maxRetainedBytes": self._max_bytes}

    def metrics(self):
        """Count immutable verification attempts. Concurrent misses each do real work."""
        with self._lock:
            return {
                "counters": {"signature_cache_hits": self._hits, "signature_cache_misses": self._misses,
                             "signature_cache_evictions": self._evictions},
                "gauges": {"signature_cache_entries": len(self._entries),
                           "signature_cache_retained_bytes": self._retained_locked()},
            }

    def verify(self, public_key: bytes, message: bytes, signature: bytes, verifier) -> bool:
        # Preserve verification behavior for any otherwise supported bytes-like
        # inputs without retaining mutable buffers or arbitrarily large keys.
        if (type(public_key) is not bytes or len(public_key) not in (33, 65)
                or type(signature) is not bytes or len(signature) != 64 or type(message) is not bytes):
            return verifier(public_key, message, signature) is True
        candidate = (public_key, signature, hashlib.sha256(message).digest())
        with self._lock:
            if candidate in self._entries:
                self._hits = min(self._hits + 1, MAX_OBSERVATIONS)
                self._entries.move_to_end(candidate)
                return True
            self._misses = min(self._misses + 1, MAX_OBSERVATIONS)
        if verifier(public_key, message, signature) is not True:
            return False
        # Include the separately retained integer charge. Each byte string is
        # counted in full even when several entries share the same key object.
        charge = _owned_size(candidate) + sum(_owned_size(part) for part in candidate) + _owned_size(0)
        with self._lock:
            # Another successful verifier may have inserted the same immutable
            # tuple while this thread performed cryptography outside the lock.
            if candidate in self._entries:
                self._entries.move_to_end(candidate)
                return True
            if self._fixed_bytes + charge + _owned_size(OrderedDict()) > self._max_bytes:
                return True
            while len(self._entries) >= self._max_entries:
                self._evict_locked()
            self._entries[candidate] = charge
            self._entry_bytes += charge
            while self._entries and self._retained_locked() > self._max_bytes:
                self._evict_locked()
            return True
