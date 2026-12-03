# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Authenticate, extract, and invoke a Realm Network V3 release archive.

Install this file and storage_guard.py from a trusted checkout into
/usr/local/lib/particle-masterserver before accepting a release archive.  The
installed copy is the trust boundary; never invoke this module from a candidate
bundle.
"""

from __future__ import annotations

import argparse
import grp
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import subprocess
import sys
import tarfile


TRUSTED_ROOT = Path("/usr/local/lib/particle-masterserver")
ARCHIVE_ROOT = Path("/var/cache/particle-masterserver")
ADMISSION_ROOT = Path("/var/cache/particle-release-admission")
MAX_ARCHIVE_BYTES = 1_000_000_000
MAX_EXTRACTED_BYTES = 4_000_000_000
MAX_MEMBERS = 200_000
MAX_MANIFEST_BYTES = 4_000_000
DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
VERSION_PATTERN = re.compile(r"[0-9][A-Za-z0-9._-]{0,63}\Z")


def _require_secure_path(path: Path, *, directory: bool) -> None:
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if path.is_symlink() or not expected(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        kind = "directory" if directory else "file"
        raise ValueError(f"trusted {kind} must be root-owned and not group/world writable: {path}")


def require_trusted_installation() -> None:
    if os.geteuid() != 0:
        raise ValueError("release admission must run as root")
    expected_script = TRUSTED_ROOT / "release_admission.py"
    if Path(__file__).absolute() != expected_script:
        raise ValueError(f"run the preinstalled release admission control at {expected_script}")
    for parent in (Path("/"), Path("/usr"), Path("/usr/local"), Path("/usr/local/lib"), TRUSTED_ROOT):
        _require_secure_path(parent, directory=True)
    _require_secure_path(expected_script, directory=False)
    _require_secure_path(TRUSTED_ROOT / "storage_guard.py", directory=False)


def _open_archive(path: Path) -> tuple[int, os.stat_result]:
    if not path.is_absolute():
        raise ValueError("archive path must be absolute")
    lexical = Path(os.path.abspath(path))
    if not lexical.is_relative_to(ARCHIVE_ROOT):
        raise ValueError(f"archive must be staged beneath {ARCHIVE_ROOT}")
    relative = lexical.relative_to(ARCHIVE_ROOT)
    if not relative.parts:
        raise ValueError("archive path must name a file beneath the archive root")
    parent_descriptor = os.open(
        ARCHIVE_ROOT,
        os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY,
    )
    try:
        for part in relative.parts[:-1]:
            next_descriptor = os.open(
                part,
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY,
                dir_fd=parent_descriptor,
            )
            os.close(parent_descriptor)
            parent_descriptor = next_descriptor
        descriptor = os.open(
            relative.parts[-1],
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=parent_descriptor,
        )
    finally:
        os.close(parent_descriptor)
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_ARCHIVE_BYTES:
        os.close(descriptor)
        raise ValueError("archive must be a nonempty bounded regular file")
    return descriptor, info


def snapshot_verified_archive(source: Path, snapshot: Path, expected_sha256: str) -> None:
    """Copy one untrusted inode and authenticate the root-owned snapshot."""
    if DIGEST_PATTERN.fullmatch(expected_sha256) is None:
        raise ValueError("archive SHA-256 must contain 64 lowercase hexadecimal characters")
    source_descriptor, before = _open_archive(source)
    target_descriptor = -1
    try:
        target_descriptor = os.open(
            snapshot,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
        )
        digest = hashlib.sha256()
        copied = 0
        while True:
            block = os.read(source_descriptor, 1024 * 1024)
            if not block:
                break
            copied += len(block)
            if copied > MAX_ARCHIVE_BYTES:
                raise ValueError("archive exceeds the admission byte limit")
            digest.update(block)
            view = memoryview(block)
            while view:
                written = os.write(target_descriptor, view)
                if written <= 0:
                    raise OSError("short archive snapshot write")
                view = view[written:]
        os.fsync(target_descriptor)
        after = os.fstat(source_descriptor)
        identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        if copied != before.st_size or identity_before != identity_after:
            raise ValueError("archive changed while its root-owned snapshot was created")
        if not hmac.compare_digest(digest.hexdigest(), expected_sha256):
            raise ValueError("archive does not match the independently approved SHA-256")
    finally:
        os.close(source_descriptor)
        if target_descriptor >= 0:
            os.close(target_descriptor)


def _member_parts(name: str) -> tuple[str, ...]:
    if not name or "\\" in name or "\0" in name:
        raise ValueError("archive contains an unsafe member path")
    normalized_name = name[:-1] if name.endswith("/") else name
    raw_parts = tuple(normalized_name.split("/"))
    path = PurePosixPath(*raw_parts)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in raw_parts):
        raise ValueError("archive contains an unsafe member path")
    if len(path.parts) > 128 or any(len(part.encode("utf-8")) > 255 for part in path.parts):
        raise ValueError("archive member path exceeds admission limits")
    return path.parts


def _mkdir_parents(path: Path, root: Path) -> None:
    pending: list[Path] = []
    candidate = path
    while candidate != root and not candidate.exists():
        pending.append(candidate)
        candidate = candidate.parent
    if candidate != root and (candidate.is_symlink() or not candidate.is_dir()):
        raise ValueError("archive member parent is not a real directory")
    for directory in reversed(pending):
        directory.mkdir(mode=0o755)
        os.chmod(directory, 0o755)


def _create_work_root(parent: Path, particle_gid: int) -> Path:
    for _ in range(64):
        candidate = parent / f"release-{secrets.token_hex(16)}"
        previous_umask = os.umask(0o027)
        try:
            candidate.mkdir(mode=0o2750)
        except FileExistsError:
            continue
        finally:
            os.umask(previous_umask)
        info = candidate.lstat()
        if info.st_uid != 0 or info.st_gid != particle_gid or stat.S_IMODE(info.st_mode) != 0o2750:
            raise ValueError("admission work directory did not inherit secure ownership")
        return candidate
    raise ValueError("unable to allocate a unique admission work directory")


def extract_verified_archive(snapshot: Path, destination: Path) -> Path:
    """Extract regular files and directories without trusting archive metadata."""
    destination.mkdir(mode=0o755)
    os.chmod(destination, 0o755)
    top_level: str | None = None
    declared_root = False
    observed: set[tuple[str, ...]] = set()
    member_count = 0
    extracted_bytes = 0
    with snapshot.open("rb") as source, tarfile.open(fileobj=source, mode="r:gz") as archive:
        for member in archive:
            member_count += 1
            if member_count > MAX_MEMBERS:
                raise ValueError("archive contains too many members")
            parts = _member_parts(member.name)
            if top_level is None:
                top_level = parts[0]
            if parts[0] != top_level or parts in observed:
                raise ValueError("archive must contain one non-duplicated top-level release directory")
            observed.add(parts)
            target = destination.joinpath(*parts)
            if len(parts) == 1:
                if not member.isdir():
                    raise ValueError("archive top-level release member must be a directory")
                declared_root = True
            if member.mode & (stat.S_ISUID | stat.S_ISGID):
                raise ValueError("archive contains a set-id member")
            if member.isdir():
                _mkdir_parents(target.parent, destination)
                try:
                    target.mkdir(mode=0o755)
                except FileExistsError:
                    if target.is_symlink() or not target.is_dir():
                        raise ValueError("archive directory collides with another member") from None
                os.chmod(target, 0o755)
                continue
            if not member.isfile():
                raise ValueError("archive may contain only regular files and directories")
            extracted_bytes += member.size
            if member.size < 0 or extracted_bytes > MAX_EXTRACTED_BYTES:
                raise ValueError("archive extracted size exceeds admission limits")
            _mkdir_parents(target.parent, destination)
            descriptor = os.open(
                target,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o755 if member.mode & 0o111 else 0o644,
            )
            try:
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise ValueError("archive regular member has no payload")
                remaining = member.size
                with extracted:
                    while remaining:
                        block = extracted.read(min(1024 * 1024, remaining))
                        if not block:
                            raise ValueError("archive member ended before its declared size")
                        view = memoryview(block)
                        while view:
                            written = os.write(descriptor, view)
                            if written <= 0:
                                raise OSError("short extracted file write")
                            view = view[written:]
                        remaining -= len(block)
                    if extracted.read(1):
                        raise ValueError("archive member exceeds its declared size")
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    if top_level is None or not declared_root:
        raise ValueError("archive does not declare one top-level release directory")
    release_root = destination / top_level
    if release_root.is_symlink() or not release_root.is_dir():
        raise ValueError("extracted release root is invalid")
    return release_root


def _read_manifest_version(release_root: Path) -> str:
    manifest_path = release_root / "RELEASE-MANIFEST.json"
    info = manifest_path.lstat()
    if manifest_path.is_symlink() or not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_MANIFEST_BYTES:
        raise ValueError("release manifest must be a bounded regular file")

    def unique_object(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("release manifest contains duplicate properties")
        return value

    value = json.loads(manifest_path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    if not isinstance(value, dict) or not isinstance(value.get("version"), str):
        raise ValueError("release manifest version is missing")
    return value["version"]


def _candidate_environment(release_root: Path, work_root: Path, digest: str) -> dict[str, str]:
    environment = {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PARTICLE_RELEASE_ARCHIVE_SHA256": digest,
        "PARTICLE_RELEASE_ADMISSION_ROOT": str(work_root),
        "PARTICLE_RELEASE_BUNDLE_ROOT": str(release_root),
    }
    for name in ("LANG", "LC_ALL", "LC_CTYPE", "PARTICLE_STORAGE_GUARD_PID", "TMPDIR"):
        if name in os.environ:
            environment[name] = os.environ[name]
    return environment


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--action", choices=("preflight", "cutover"), required=True)
    parser.add_argument("candidate_arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    candidate_arguments = args.candidate_arguments[1:] if args.candidate_arguments[:1] == ["--"] else args.candidate_arguments
    try:
        require_trusted_installation()
        if VERSION_PATTERN.fullmatch(args.version) is None:
            raise ValueError("version is invalid")
        if len(candidate_arguments) > 64 or any(len(value) > 4096 for value in candidate_arguments):
            raise ValueError("candidate argument list exceeds admission limits")
        if any(value == "--bundle-root" or value.startswith("--bundle-root=")
               or value == "--version" or value.startswith("--version=") for value in candidate_arguments):
            raise ValueError("bundle root and version are controlled by release admission")
        for parent in (Path("/"), Path("/var"), Path("/var/cache"), ADMISSION_ROOT):
            _require_secure_path(parent, directory=True)
        particle_gid = grp.getgrnam("particle").gr_gid
        os.chown(ADMISSION_ROOT, 0, particle_gid)
        os.chmod(ADMISSION_ROOT, 0o2750)
        work_root = _create_work_root(ADMISSION_ROOT, particle_gid)
        _require_secure_path(work_root, directory=True)
        snapshot = work_root / "release.tar.gz"
        snapshot_verified_archive(args.archive, snapshot, args.archive_sha256)
        release_root = extract_verified_archive(snapshot, work_root / "payload")
        if _read_manifest_version(release_root) != args.version:
            raise ValueError("release manifest version does not match --version")
        entrypoint = release_root / "Masterserver" / "deployment" / "realm-network-v3" / "scripts" / f"{args.action}.sh"
        info = entrypoint.lstat()
        if entrypoint.is_symlink() or not stat.S_ISREG(info.st_mode):
            raise ValueError("authenticated release entrypoint is missing or invalid")
        command = [
            "/usr/bin/bash", "--noprofile", "--norc", str(entrypoint), *candidate_arguments,
            "--bundle-root", str(release_root), "--version", args.version,
        ]
        print(f"Release admission: authenticated {args.archive_sha256}; retained bundle: {release_root}", flush=True)
        return subprocess.run(
            command,
            env=_candidate_environment(release_root, work_root, args.archive_sha256),
            check=False,
        ).returncode
    except (OSError, ValueError, tarfile.TarError) as error:
        print(f"Release admission: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
