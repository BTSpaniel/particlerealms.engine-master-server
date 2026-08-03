# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Fail-closed verification for an extracted Realm Network V3 release."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

sys.dont_write_bytecode = True

from release_common import (  # noqa: E402 - disable bytecode before loading local verifier helpers
    FORBIDDEN_NAMES,
    FORBIDDEN_SUFFIXES,
    RELEASE_MANIFEST_FORMAT,
    contains_private_key,
    sha256_file,
    source_digest,
    validate_client_source_records,
    validate_test_receipt,
)


def verify(root: Path, expected_version: str | None = None) -> dict:
    root = root.resolve(strict=True)
    manifest_path = root / "RELEASE-MANIFEST.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"release manifest is unreadable: {exc}") from exc
    if manifest.get("format") != RELEASE_MANIFEST_FORMAT:
        raise ValueError("release manifest format is invalid")
    if expected_version is not None and manifest.get("version") != expected_version:
        raise ValueError("release manifest version does not match --expected-version")
    if manifest.get("physicalPiContacted") is not False:
        raise ValueError("release manifest must attest that no Pi was contacted")
    key_policy = manifest.get("persistentKeyPolicy")
    if key_policy != {"directory": "/etc/particle-masterserver", "includedInArchive": False}:
        raise ValueError("persistent signing-key policy is missing or invalid")
    records = manifest.get("files")
    if not isinstance(records, list) or not records:
        raise ValueError("release manifest file list is empty")

    expected: set[str] = set()
    for record in records:
        if not isinstance(record, dict) or set(record) != {"path", "bytes", "sha256"}:
            raise ValueError("release manifest contains an invalid file record")
        relative = record["path"]
        if not isinstance(relative, str) or relative.startswith(("/", "\\")) or ".." in Path(relative).parts:
            raise ValueError("release manifest contains an unsafe path")
        path = root / relative
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"release file is missing, non-regular, or a symlink: {relative}")
        mode = path.stat().st_mode
        if mode & (stat.S_ISUID | stat.S_ISGID):
            raise ValueError(f"release file has a set-id bit: {relative}")
        if path.stat().st_size != record["bytes"] or sha256_file(path) != record["sha256"]:
            raise ValueError(f"release file digest mismatch: {relative}")
        lowered = path.name.lower()
        if lowered in FORBIDDEN_NAMES or path.suffix.lower() in FORBIDDEN_SUFFIXES:
            raise ValueError(f"forbidden secret-bearing filename in bundle: {relative}")
        data = path.read_bytes()
        if contains_private_key(data):
            raise ValueError(f"private key material found in bundle: {relative}")
        expected.add(relative)
    actual = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and path != manifest_path
    }
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise ValueError(f"bundle file set mismatch; missing={missing}, extra={extra}")
    release_source_records = [record for record in records if record["path"] != "TEST-RECEIPT.json"]
    release_digest = source_digest(release_source_records)
    if release_digest != manifest.get("releaseSourceDigest"):
        raise ValueError("Pi release source digest does not match its per-file inventory")
    client_records = validate_client_source_records(manifest.get("clientSourceEvidence"))
    client_digest = source_digest(client_records)
    if client_digest != manifest.get("clientSourceDigest"):
        raise ValueError("client source evidence digest is invalid")
    if source_digest(release_source_records + client_records) != manifest.get("sourceDigest"):
        raise ValueError("combined release source digest is invalid")
    try:
        receipt = json.loads((root / "TEST-RECEIPT.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"local test receipt is unreadable: {exc}") from exc
    validate_test_receipt(
        receipt,
        expected_source_digest=manifest.get("sourceDigest"),
        expected_client_records=client_records,
    )
    if (root / "Masterserver" / "app").is_dir() is False:
        raise ValueError("Masterserver application tree is missing")
    if os.path.commonpath((str(root), str((root / "Masterserver").resolve()))) != str(root):
        raise ValueError("Masterserver path escapes the bundle root")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify an extracted Realm Network V3 release")
    parser.add_argument("bundle_root", type=Path)
    parser.add_argument("--expected-version")
    args = parser.parse_args()
    try:
        manifest = verify(args.bundle_root, args.expected_version)
    except (OSError, ValueError) as exc:
        print(f"Bundle verification: FAIL: {exc}")
        return 1
    print(f"Bundle verification: PASS (version {manifest['version']}, {len(manifest['files'])} files)")
    print("Persistent key policy: PASS (/etc/particle-masterserver is external and absent)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
