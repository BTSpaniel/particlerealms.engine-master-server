# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Build a deterministic, checksummed Realm Network V3 Pi/VPS handoff archive."""

from __future__ import annotations

import argparse
import gzip
import io
import json
import shutil
import tarfile
import tempfile
from pathlib import Path

from release_common import (
    ARCHIVE_MANIFEST_FORMAT,
    RELEASE_MANIFEST_FORMAT,
    archive_relative_path,
    client_source_evidence,
    current_source_inventory,
    read_release_object,
    release_source_inventory,
    release_files,
    sha256_bytes,
    sha256_file,
    source_digest,
    validate_test_receipt,
    validate_version,
)


def _load_receipt(
    path: Path,
    expected_digest: str,
    expected_client_records: list[dict[str, int | str]],
) -> dict:
    return validate_test_receipt(
        read_release_object(path, "test receipt"),
        expected_source_digest=expected_digest,
        expected_client_records=expected_client_records,
    )


def _tar_bytes(root: Path, release_name: str) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
        root_info = tarfile.TarInfo(release_name)
        root_info.type = tarfile.DIRTYPE
        root_info.mode = 0o755
        root_info.mtime = 0
        archive.addfile(root_info)
        for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                raise ValueError(f"release staging contains a symlink: {relative}")
            info = archive.gettarinfo(str(path), arcname=f"{release_name}/{relative}")
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mtime = 0
            if path.is_dir():
                info.mode = 0o755
                archive.addfile(info)
            else:
                info.mode = 0o755 if path.suffix == ".sh" else 0o644
                with path.open("rb") as handle:
                    archive.addfile(info, handle)
    compressed = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=compressed, mtime=0, compresslevel=9) as zipper:
        zipper.write(output.getvalue())
    return compressed.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the immutable Realm Network V3 Pi/VPS archive")
    parser.add_argument("--version", required=True)
    parser.add_argument("--test-receipt", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    version = validate_version(args.version)
    release_name = f"particle-masterserver-realm-network-v3-{version}"
    archive_path = args.output_dir / f"{release_name}.tar.gz"
    manifest_path = args.output_dir / f"{release_name}.manifest.json"
    sums_path = args.output_dir / f"{release_name}.sha256"
    for output in (archive_path, manifest_path, sums_path):
        if output.exists():
            parser.error(f"refusing to overwrite immutable output: {output}")

    source_records, digest = current_source_inventory()
    release_records, release_digest = release_source_inventory()
    client_records, client_digest = client_source_evidence()
    if digest != source_digest(release_records + client_records):
        raise ValueError("combined source inventory is internally inconsistent")
    receipt = _load_receipt(args.test_receipt, digest, client_records)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    # Keep simultaneous staging and archive growth inside the admitted output
    # root instead of silently creating a second tree in the system temp area.
    with tempfile.TemporaryDirectory(prefix=".release-stage-", dir=args.output_dir) as temporary:
        staging = Path(temporary) / release_name
        staging.mkdir()
        for source in release_files():
            target = staging / archive_relative_path(source)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        receipt_target = staging / "TEST-RECEIPT.json"
        receipt_target.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        internal_receipt_hash = sha256_file(receipt_target)
        payload_records = [
            {
                "path": path.relative_to(staging).as_posix(),
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
            for path in sorted(staging.rglob("*"))
            if path.is_file()
        ]
        archived_source_records = [
            record for record in payload_records if record["path"] != "TEST-RECEIPT.json"
        ]
        ordered_archived_records = sorted(archived_source_records, key=lambda item: str(item["path"]))
        ordered_release_records = sorted(release_records, key=lambda item: str(item["path"]))
        if ordered_archived_records != ordered_release_records:
            raise ValueError("staged Pi source does not match the recorded release inventory")
        final_records, final_digest = current_source_inventory()
        if final_digest != digest or final_records != source_records:
            raise ValueError("source tree changed while the release archive was being built")
        internal_manifest = {
            "format": RELEASE_MANIFEST_FORMAT,
            "version": version,
            "createdAt": receipt["createdAt"],
            "sourceDigest": digest,
            "releaseSourceDigest": release_digest,
            "clientSourceDigest": client_digest,
            "clientSourceEvidence": client_records,
            "files": payload_records,
            "persistentKeyPolicy": {
                "directory": "/etc/particle-masterserver",
                "includedInArchive": False,
            },
            "physicalPiContacted": False,
        }
        (staging / "RELEASE-MANIFEST.json").write_text(
            json.dumps(internal_manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        archive_bytes = _tar_bytes(staging, release_name)

    archive_path.write_bytes(archive_bytes)
    archive_hash = sha256_bytes(archive_bytes)
    external_manifest = {
        "format": ARCHIVE_MANIFEST_FORMAT,
        "version": version,
        "archive": archive_path.name,
        "bytes": len(archive_bytes),
        "sha256": archive_hash,
        "sourceDigest": digest,
        "releaseSourceDigest": release_digest,
        "clientSourceDigest": client_digest,
        "clientSourceEvidence": client_records,
        "testReceiptSha256": internal_receipt_hash,
        "aarch64Locks": [
            "Masterserver/requirements-pi.lock",
            "Masterserver/requirements.lock",
            "Masterserver/requirements-pi313-uvloop.lock",
        ],
        "ubuntu2404X86_64Lock": "Masterserver/requirements-ubuntu2404-x86_64.lock",
    }
    manifest_path.write_text(json.dumps(external_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sums_path.write_text(f"{archive_hash}  {archive_path.name}\n", encoding="ascii")
    print(f"Realm Network V3 release archive: {archive_path.resolve()}")
    print(f"SHA-256: {archive_hash}")
    print(f"Manifest: {manifest_path.resolve()}")
    print(f"Checksum file: {sums_path.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
