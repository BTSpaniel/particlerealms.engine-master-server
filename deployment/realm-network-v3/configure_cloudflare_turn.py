# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Install a complete Cloudflare TURN credential pair without echoing it."""

from __future__ import annotations

import getpass
import hmac
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path


ENV_FILE = Path("/etc/particle-masterserver.env")
BACKUP_ROOT = Path("/var/backups/particle-masterserver/cloudflare-turn-config")
KEY_ID_NAME = "PARTICLE_CLOUDFLARE_TURN_KEY_ID"
TOKEN_NAME = "PARTICLE_CLOUDFLARE_TURN_API_TOKEN"
KEY_PATTERN = re.compile(r"[A-Z][A-Z0-9_]*\Z")
KEY_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{32}\Z")
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{64}\Z")
MAX_ENV_BYTES = 1_048_576


def _validated_credentials(key_id: str, token: str) -> tuple[str, str]:
    key_id = key_id.strip()
    if not KEY_ID_PATTERN.fullmatch(key_id):
        raise ValueError("Cloudflare TURN key ID must be exactly 32 letters, digits, underscores, or hyphens")
    if not TOKEN_PATTERN.fullmatch(token):
        raise ValueError("Cloudflare TURN API token must be exactly 64 letters, digits, underscores, or hyphens")
    return key_id, token


def _parse_environment(text: str) -> tuple[list[str], dict[str, int]]:
    lines = text.splitlines(keepends=True)
    positions: dict[str, int] = {}
    for index, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in raw:
            raise ValueError(f"invalid environment line {index + 1}")
        key = raw.split("=", 1)[0].strip()
        if not KEY_PATTERN.fullmatch(key) or key in positions:
            raise ValueError(f"invalid or duplicate environment key on line {index + 1}")
        positions[key] = index
    return lines, positions


def _render_environment(text: str, key_id: str, token: str) -> str:
    lines, positions = _parse_environment(text)
    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] += "\n"
    for name, value in ((KEY_ID_NAME, key_id), (TOKEN_NAME, token)):
        rendered = f"{name}={value}\n"
        if name in positions:
            lines[positions[name]] = rendered
        else:
            lines.append(rendered)
    return "".join(lines)


def _same_file(left: os.stat_result, right: os.stat_result) -> bool:
    attributes = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_size", "st_mtime_ns")
    return all(getattr(left, name, None) == getattr(right, name, None) for name in attributes)


def _reject_symlink_components(path: Path) -> None:
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"path component must not be a symlink: {current}")
        if current != path and not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"parent path component must be a directory: {current}")


def install_credentials(
    env_file: Path,
    backup_root: Path,
    key_id: str,
    token: str,
    *,
    timestamp: str | None = None,
    require_root_owner: bool = True,
) -> str:
    """Atomically install the pair and return its non-secret backup ID."""

    key_id, token = _validated_credentials(key_id, token)
    env_file = env_file.absolute()
    backup_root = backup_root.absolute()
    _reject_symlink_components(env_file.parent)
    _reject_symlink_components(backup_root)
    info = env_file.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("environment file must be a regular non-symlink file")
    if os.name != "nt" and mode not in {0o600, 0o640}:
        raise ValueError("environment file mode must be 0600 or 0640")
    if require_root_owner and getattr(info, "st_uid", 0) != 0:
        raise ValueError("environment file must be owned by root")
    if info.st_size > MAX_ENV_BYTES:
        raise ValueError("environment file exceeds the 1 MiB safety limit")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(env_file, flags)
    try:
        opened = os.fstat(descriptor)
        if not _same_file(info, opened) or not stat.S_ISREG(opened.st_mode):
            raise RuntimeError("environment file changed during inspection")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(65_536, MAX_ENV_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_ENV_BYTES:
                raise ValueError("environment file exceeds the 1 MiB safety limit")
        final = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    original = b"".join(chunks)
    if not _same_file(opened, final) or not _same_file(opened, env_file.lstat()):
        raise RuntimeError("environment file changed during inspection")
    text = original.decode("utf-8", errors="strict")
    rendered = _render_environment(text, key_id, token).encode("utf-8")
    if len(rendered) > MAX_ENV_BYTES:
        raise ValueError("updated environment file exceeds the 1 MiB safety limit")

    backup_id = timestamp or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", backup_id):
        raise ValueError("backup timestamp is invalid")
    backup_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    _reject_symlink_components(backup_root)
    backup_info = backup_root.lstat()
    if not stat.S_ISDIR(backup_info.st_mode):
        raise ValueError("backup root must be a directory")
    if require_root_owner and getattr(backup_info, "st_uid", 0) != 0:
        raise ValueError("backup root must be owned by root")
    os.chmod(backup_root, 0o700)
    backup_dir = backup_root / backup_id
    backup_dir.mkdir(mode=0o700)
    os.chmod(backup_dir, 0o700)
    backup_file = backup_dir / env_file.name
    with backup_file.open("xb") as handle:
        handle.write(original)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(backup_file, 0o600)

    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{env_file.name}.cloudflare-turn-", dir=env_file.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
            if hasattr(os, "fchmod"):
                os.fchmod(handle.fileno(), mode)
            if hasattr(os, "fchown"):
                os.fchown(handle.fileno(), info.st_uid, info.st_gid)
        if not hasattr(os, "fchmod"):
            os.chmod(temporary, mode)
        if not _same_file(opened, env_file.lstat()):
            raise RuntimeError("environment file changed before atomic replacement")
        os.replace(temporary, env_file)
        if os.name != "nt":
            directory = os.open(env_file.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)
    return backup_id


def main() -> int:
    if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("Cloudflare TURN credential installation: FAIL: run with sudo/root on the Pi")
        return 1
    try:
        key_id = getpass.getpass("Cloudflare TURN key ID (32 characters, hidden): ")
        token = getpass.getpass("Cloudflare TURN API token (hidden): ")
        confirmation = getpass.getpass("Repeat Cloudflare TURN API token (hidden): ")
        if not token or not hmac.compare_digest(token, confirmation):
            raise ValueError("hidden API-token entries did not match")
        backup_id = install_credentials(ENV_FILE, BACKUP_ROOT, key_id, token)
    except (EOFError, OSError, UnicodeError, ValueError, RuntimeError) as exc:
        print(f"Cloudflare TURN credential installation: FAIL: {exc}")
        return 1
    finally:
        key_id = ""
        token = ""
        confirmation = ""
    print("Cloudflare TURN credential installation: PASS")
    print(f"Backup ID: {backup_id}")
    print("Complete credential pair installed atomically without display")
    print("Services restarted: no")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
