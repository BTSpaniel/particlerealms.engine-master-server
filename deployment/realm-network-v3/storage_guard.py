# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Linux deployment/runtime supervisor with shared reservations and bounded logs.

This enforces the configured host allocation. Cross-host project admission must
still be performed by the canonical project coordinator before deployment.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import selectors
import signal
import shutil
import stat
import subprocess
import sys
import time

MAX_BYTES = 5_000_000_000
MIN_FREE = 20_000_000_000
MAX_LOG = 10_000_000
REQUIRED_ROOTS = (
    "/opt/particle-masterserver", "/opt/particle-masterserver-stage",
    "/var/lib/particle-masterserver", "/var/backups/particle-masterserver",
    "/var/cache/particle-masterserver", "/var/cache/particle-release-admission",
    "/var/log/particle-masterserver",
    "/var/lib/particle-turn", "/etc/particle-masterserver",
)
CONTROL = Path("/var/lib/particle-masterserver/storage-control")


def unlinked(path: Path) -> Path:
    if not path.is_absolute():
        raise ValueError("storage paths must be absolute")
    for parent in (path, *path.parents):
        if parent.is_symlink():
            raise ValueError(f"linked storage root: {path}")
    return path


def load_policy(path: Path) -> tuple[list[Path], int, int]:
    unlinked(path)
    info = path.stat()
    if info.st_size > 64_000 or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("storage policy must be root-owned and not group/world writable")
    value = json.loads(path.read_text(encoding="utf-8"))
    budget, reserve = value["budgetBytes"], value["minimumFreeBytes"]
    if type(budget) is not int or not 0 < budget <= MAX_BYTES or type(reserve) is not int or reserve < MIN_FREE:
        raise ValueError("storage policy cannot weaken its 5 GB allocation or 20 GB free reserve")
    if not value.get("canonicalProject") or not isinstance(value["roots"], list):
        raise ValueError("canonical project and all generated roots must be registered")
    roots = [unlinked(Path(item)) for item in value["roots"]]
    if not set(map(Path, REQUIRED_ROOTS)).issubset(roots):
        raise ValueError("deployment, state, staging, backup, cache and log roots are required")
    machine_id = Path("/etc/machine-id").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{32}", machine_id):
        raise ValueError("invalid machine identity for the bounded journal namespace")
    roots.append(Path("/var/log/journal") / f"{machine_id}.particle-masterserver")
    return sorted(set(roots)), budget, reserve


def measure(roots: list[Path]) -> tuple[int, int]:
    total = logs = count = 0
    deadline = time.monotonic() + 30
    visited: set[Path] = set()
    for root in roots:
        unlinked(root)
        if not root.exists():
            continue
        stack = [root]
        while stack:
            path = stack.pop()
            if path in visited:
                continue
            visited.add(path)
            count += 1
            if count > 200_000 or time.monotonic() > deadline:
                raise ValueError("storage measurement incomplete; refusing further production")
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                # Count the link itself; never traverse it or claim its target
                # as a measured output. Escapes are forbidden in owned roots.
                target = path.resolve(strict=True)
                if not any(target.is_relative_to(candidate) for candidate in roots):
                    raise ValueError(f"storage link escapes registered roots: {path}")
                total += info.st_size
            elif stat.S_ISDIR(info.st_mode):
                stack.extend(path.iterdir())
            elif stat.S_ISREG(info.st_mode):
                total += info.st_size
                if ".log" in path.name or ".journal" in path.name:
                    logs += info.st_size
                    if info.st_size > MAX_LOG:
                        raise ValueError(f"individual log exceeded 10 MB: {path}")
            else:
                raise ValueError(f"unexpected special file in generated storage: {path}")
    if logs > 100_000_000:
        raise ValueError("combined project logs exceeded 100 MB")
    return total, logs


def free_space(roots: list[Path], minimum: int, planned: int = 0) -> None:
    for root in roots:
        existing = root
        while not existing.exists():
            existing = existing.parent
        if shutil.disk_usage(existing).free - planned < minimum:
            raise ValueError("generated filesystem cannot preserve the 20 GB free reserve")


def process_identity(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        # ProtectProc=invisible can hide a root-owned deployment from the
        # unprivileged runtime. Never reclaim its reservation merely because
        # /proc cannot reveal the process start time.
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return None
        except PermissionError:
            pass
        return "unobservable-live-process"


def service_owner(path: Path) -> None:
    if os.geteuid() == 0:
        import pwd
        account = pwd.getpwnam("particle")
        os.chown(path, account.pw_uid, account.pw_gid)


@contextmanager
def reservations():
    import fcntl
    unlinked(CONTROL)
    CONTROL.mkdir(mode=0o700, parents=True, exist_ok=True)
    service_owner(CONTROL)
    lock = CONTROL / "producer.lock"
    unlinked(lock)
    descriptor = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    service_owner(lock)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        registry = unlinked(CONTROL / "reservations.json")
        if registry.exists() and registry.stat().st_size > 64_000:
            raise ValueError("reservation registry is oversized")
        entries = json.loads(registry.read_text()) if registry.exists() else {}
        if not isinstance(entries, dict) or len(entries) > 64:
            raise ValueError("reservation registry is invalid")
        for key, item in entries.items():
            if not key.isdecimal() or not isinstance(item, dict) or type(item.get("bytes")) is not int or not 0 < item["bytes"] <= MAX_BYTES or not isinstance(item.get("start"), str) or item.get("role") not in {"runtime", "quorum", "deployment", "rollback"}:
                raise ValueError("reservation registry contains an invalid owner or allocation")
        entries = {key: item for key, item in entries.items() if process_identity(int(key)) in {item["start"], "unobservable-live-process"}}
        yield entries
        temporary = unlinked(CONTROL / "reservations.next")
        descriptor_next = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor_next, "w", encoding="utf-8") as output:
            json.dump(entries, output, sort_keys=True)
            output.flush()
            os.fsync(output.fileno())
        service_owner(temporary)
        os.replace(temporary, registry)
    finally:
        os.close(descriptor)


def write_log(path: Path, payload: bytes) -> None:
    unlinked(path)
    while payload:
        size = path.stat().st_size if path.exists() else 0
        if size >= MAX_LOG:
            previous = unlinked(path.with_suffix(path.suffix + ".1"))
            os.replace(path, previous)
            size = 0
        chunk, payload = payload[:MAX_LOG - size], payload[MAX_LOG - size:]
        descriptor = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "ab") as output:
            output.write(chunk)
        service_owner(path)


def prepare_log(path: Path) -> None:
    marker = unlinked(path.with_suffix(".owner.json"))
    if marker.exists():
        if marker.stat().st_size > 1024 or json.loads(marker.read_text()) != {"format": "particle-storage-log/1", "name": path.name}:
            raise ValueError("log ownership record is invalid")
        return
    if path.exists() or path.with_suffix(path.suffix + ".1").exists():
        raise ValueError("refusing to rotate pre-existing logs without ownership evidence")
    descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump({"format": "particle-storage-log/1", "name": path.name}, output)
    service_owner(marker)


def stop_owned(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)


def require_admission(role: str) -> None:
    owner = os.environ.get("PARTICLE_STORAGE_GUARD_PID", "")
    if role not in {"deployment", "rollback", "quorum"} or not owner.isdecimal():
        raise ValueError("an admitted storage supervisor is required")
    registry = unlinked(CONTROL / "reservations.json")
    if registry.stat().st_size > 64_000:
        raise ValueError("reservation evidence is oversized")
    item = json.loads(registry.read_text()).get(owner)
    if not item or item.get("role") != role or item.get("start") != process_identity(int(owner)):
        raise ValueError("storage supervisor reservation is missing or stale")
    parent = os.getppid()
    for _ in range(64):
        if parent == int(owner):
            return
        if parent <= 1:
            break
        parent = int(Path(f"/proc/{parent}/stat").read_text().rsplit(")", 1)[1].split()[1])
    raise ValueError("the admitted supervisor does not own this producer process")


def shrink_reservation(remaining: int) -> None:
    owner = os.environ.get("PARTICLE_STORAGE_GUARD_PID", "")
    with reservations() as entries:
        item = entries.get(owner)
        if item is None:
            raise ValueError("storage supervisor reservation is absent")
        require_admission(item["role"])
        if not 0 < remaining <= item["bytes"]:
            raise ValueError("reservation handoff may only reduce a positive future allowance")
        roots, _, _ = load_policy(Path(item["policy"]))
        total, _ = measure(roots)
        item["bytes"] = remaining
        item["growthLimit"] = min(item["growthLimit"], total + remaining)


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--shrink-reservation":
        try:
            shrink_reservation(int(sys.argv[2]))
        except (OSError, ValueError, KeyError) as error:
            print(f"Storage guard: handoff refused: {error}", file=sys.stderr)
            return 1
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "--verify-role":
        try:
            require_admission(sys.argv[2])
        except (OSError, ValueError) as error:
            print(f"Storage guard: admission refused: {error}", file=sys.stderr)
            return 1
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--planned-bytes", type=int, required=True)
    parser.add_argument("--log-name", choices=("runtime", "quorum", "deployment", "rollback"), required=True)
    parser.add_argument("--max-seconds", type=int, default=0)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if os.name != "posix" or not command or not 0 < args.planned_bytes <= MAX_BYTES or args.max_seconds < 0:
        parser.error("Linux, a complete command and a positive finite growth reservation are required")
    if args.log_name not in {"runtime", "quorum"} and not 1 <= args.max_seconds <= 86400:
        parser.error("deployment and rollback producers require a duration limit of at most one day")
    roots, budget, reserve = load_policy(args.policy)
    owner = str(os.getpid())
    process = None
    admitted = False

    def checked_usage() -> int:
        total, _ = measure(roots)
        free_space(roots, reserve)
        with reservations() as entries:
            growth_limit = entries[owner]["growthLimit"]
        if total > min(budget, growth_limit):
            raise ValueError("aggregate storage or admitted growth reached its limit")
        return total

    try:
        with reservations() as entries:
            if any(item["role"] == args.log_name or (item["role"] in {"deployment", "rollback"}
                    and args.log_name in {"deployment", "rollback"}) for item in entries.values()):
                raise ValueError("another runtime or deployment producer already owns these output roots")
            baseline, _ = measure(roots)
            # Count reservations in full even if another producer has consumed
            # part of its allocation: conservative overcount cannot over-admit.
            reserved = sum(item["bytes"] for item in entries.values())
            if baseline + reserved + args.planned_bytes > budget:
                raise ValueError("current storage plus shared reservations exceeds the host allocation")
            free_space(roots, reserve, reserved + args.planned_bytes)
            entries[owner] = {"start": process_identity(os.getpid()), "bytes": args.planned_bytes, "role": args.log_name, "policy": str(args.policy), "growthLimit": baseline + args.planned_bytes}
        admitted = True
        log = Path("/var/log/particle-masterserver") / f"{args.log_name}.log"
        unlinked(log.parent).mkdir(mode=0o750, parents=True, exist_ok=True)
        service_owner(log.parent)
        prepare_log(log)
        temporary = Path("/var/cache/particle-masterserver/tmp")
        unlinked(temporary).mkdir(mode=0o700, parents=True, exist_ok=True)
        service_owner(temporary)
        environment = dict(os.environ, TMPDIR=str(temporary), PYTHONDONTWRITEBYTECODE="1", PARTICLE_STORAGE_GUARD_PID=owner)
        process = subprocess.Popen(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        started = time.monotonic()
        next_check = started
        def terminate(_signal, _frame):
            raise InterruptedError("owned producer interrupted")
        signal.signal(signal.SIGTERM, terminate)
        signal.signal(signal.SIGINT, terminate)
        while process.poll() is None or selector.get_map():
            for key, _ in selector.select(timeout=1):
                block = os.read(key.fd, 16_384)
                if block:
                    write_log(log, block)
                else:
                    selector.unregister(key.fileobj)
            now = time.monotonic()
            if now >= next_check:
                checked_usage()
                if args.max_seconds and now - started >= args.max_seconds:
                    raise ValueError("producer exceeded its admitted duration")
                next_check = now + 1
        result = process.wait()
        total = checked_usage()
        print(json.dumps({"exitCode": result, "retainedBytes": total, "remainingBytes": budget - total}))
        return result
    except (OSError, ValueError, KeyError, InterruptedError) as error:
        print(f"Storage guard: stopped owned producer: {error}", file=sys.stderr)
        return 1
    finally:
        if process is not None:
            stop_owned(process)
        if admitted:
            with reservations() as entries:
                entries.pop(owner, None)


if __name__ == "__main__":
    raise SystemExit(main())
