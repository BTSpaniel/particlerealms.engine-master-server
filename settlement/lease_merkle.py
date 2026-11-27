# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Merkle commitments for large storage leases.

The service keeps only the root. Data is split into 64 KiB chunks; a leaf is
SHA-256(0x00 || chunk) and a parent is SHA-256(0x01 || left || right). A node
without a sibling moves up unchanged. The same construction is implemented in
`engine/contribution/resources/LeaseMerkle.js`.
"""
import hashlib
import re

CHUNK_BYTES = 65536
MAX_LEASE_BYTES = 64 * 1024 ** 3
MAX_PROOF = 40


def chunk_count(byte_length):
    return (byte_length + CHUNK_BYTES - 1) // CHUNK_BYTES


def chunk_length(byte_length, index):
    count = chunk_count(byte_length)
    return CHUNK_BYTES if index < count - 1 else byte_length - CHUNK_BYTES * (count - 1)


def leaf(chunk):
    return hashlib.sha256(b"\x00" + chunk).digest()


def parent(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def levels(leaves):
    """All tree levels, leaves first; the last level holds the root."""
    built = [list(leaves)]
    while len(built[-1]) > 1:
        below = built[-1]
        built.append([parent(below[i], below[i + 1]) if i + 1 < len(below) else below[i] for i in range(0, len(below), 2)])
    return built


def proof(tree, index):
    """Sibling hashes from leaf to root, skipping levels where the node moves up alone."""
    path = []
    for level in tree[:-1]:
        sibling = index ^ 1
        if sibling < len(level):
            path.append(level[sibling].hex())
        index //= 2
    return path


def verify(root_hex, byte_length, index, chunk, path):
    """True when `chunk` is chunk `index` of the data committed by `root_hex`."""
    if type(path) is not list or len(path) > MAX_PROOF or not all(type(item) is str and re.fullmatch(r"[0-9a-f]{64}", item) for item in path):
        return False
    count = chunk_count(byte_length)
    if type(index) is not int or not 0 <= index < count or len(chunk) != chunk_length(byte_length, index):
        return False
    node, position, width, used = leaf(chunk), index, count, 0
    while width > 1:
        if position % 2 == 1 or position + 1 < width:
            if used == len(path):
                return False
            sibling = bytes.fromhex(path[used])
            used += 1
            node = parent(sibling, node) if position % 2 == 1 else parent(node, sibling)
        position //= 2
        width = (width + 1) // 2
    return used == len(path) and node.hex() == root_hex
