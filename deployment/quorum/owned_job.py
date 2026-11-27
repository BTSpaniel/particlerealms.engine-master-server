# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bounded owned-process supervisor shared by isolated quorum build and qualification."""
import argparse
import collections
from contextlib import contextmanager, ExitStack
import errno
from functools import lru_cache
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import shutil
import stat
import struct
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

SOURCE = Path(__file__).resolve().parents[2]
MAX_SCAN_DEPTH = 64
_MEASUREMENT_LOCK = threading.Lock()
FIXTURE_NAMESPACE = SOURCE / "work" / "linux-lock" / "test-phase" / "pytest-tmp"
FIXTURE_LINK_BYTES = 16384


def lock_wait_deadline(wait_seconds):
    if type(wait_seconds) is not int or not 0 <= wait_seconds <= 3600:
        raise ValueError("Producer lock waiting must be an integer in 0..3600 seconds")
    return time.monotonic() + wait_seconds


def wait_for_lock(acquire, deadline):
    """Retry only a nonblocking lock acquisition, never admission or path errors."""
    announced = False
    while True:
        try:
            return acquire()
        except OSError as error:
            # msvcrt.locking reports filename-less errno13/11. In contrast,
            # CreateFile access denial carries winerror5, sometimes no filename.
            if (error.filename is not None or error.errno not in {errno.EACCES, errno.EAGAIN}
                    or getattr(error, "winerror", None) not in {None, 33}):
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            if not announced:
                print("Waiting for the shared project producer lease; no job data created.", flush=True)
                announced = True
            time.sleep(min(1, remaining))


@contextmanager
def producer_lease(module, project, purpose, wait_seconds=0, *, deadline=None):
    """Acquire a coordinator with a bounded wait; its admission is still separate.

    ProjectCoordinator closes handles when __enter__ fails. ExitStack owns the
    successful context and all caller-body exceptions, which are never retried.
    """
    calculated = lock_wait_deadline(wait_seconds)
    deadline = calculated if deadline is None else min(deadline, calculated)
    with ExitStack() as stack:
        coordinator = wait_for_lock(lambda: stack.enter_context(module.ProjectCoordinator(project, purpose)), deadline)
        yield coordinator


def fixture_namespace(root, selected):
    if selected is None:
        return None
    selected = Path(selected)
    if (selected != FIXTURE_NAMESPACE or not selected.is_absolute()
            or not (selected.is_relative_to(root) or root.is_relative_to(selected))
            or selected.resolve() != selected.absolute()):
        raise RuntimeError("Only the exact owned pytest fixture namespace may account links")
    return selected


def fixture_target_parts(namespace, link, target, *, windows=False):
    if (not isinstance(target, str) or not target or len(target.encode("utf-8")) + 12 > FIXTURE_LINK_BYTES
            or any(character in target for character in ("\0", "\\", ":")) or target.startswith("//")):
        raise RuntimeError("Fixture link target encoding is invalid")
    if ".." in target.split("/"):
        raise RuntimeError("Fixture link target may not discard parent components")
    if not link.is_relative_to(namespace) or link == namespace:
        raise RuntimeError("Fixture link is outside its exact namespace")
    if windows:
        if namespace.drive.upper() != "C:" or namespace.anchor != "C:\\":
            raise RuntimeError("Only the canonical C: fixture namespace has an approved WSL mapping")
        logical = PurePosixPath("/mnt/c", *namespace.parts[1:])
    else:
        logical = PurePosixPath(namespace.as_posix())
    parent = logical.joinpath(*link.parent.relative_to(namespace).parts)
    normalized = PurePosixPath(posixpath.normpath(target if target.startswith("/") else str(parent / target)))
    if not normalized.is_relative_to(logical):
        raise RuntimeError("Fixture link target escapes its actual namespace")
    parts = normalized.relative_to(logical).parts
    # An alias to its own ancestor introduces a traversal cycle even though
    # metadata accounting never follows the alias.
    target_path = namespace.joinpath(*parts)
    if target_path == link or link.parent.is_relative_to(target_path):
        raise RuntimeError("Fixture link target creates a cycle")
    if len(parts) > MAX_SCAN_DEPTH:
        raise RuntimeError("Fixture link target exceeds its depth bound")
    return parts


def ordinary_fixture_target(namespace, parts, deadline):
    target = namespace.joinpath(*parts)
    if sys.platform == "linux":
        descriptors, names = [], []
        try:
            descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            descriptors.append(descriptor)
            components = (*namespace.parts[1:], *parts)
            if len(components) > MAX_SCAN_DEPTH:
                raise RuntimeError("Fixture target ancestry exceeds its depth bound")
            for index, component in enumerate(components):
                if time.monotonic() >= deadline:
                    raise RuntimeError("Fixture target check exceeded its time bound")
                # O_PATH avoids blocking on special targets. NOFOLLOW opens a
                # link itself, whose mode is then explicitly rejected.
                child = os.open(component, os.O_PATH | os.O_NOFOLLOW, dir_fd=descriptor)
                descriptors.append(child)
                info = os.fstat(child)
                names.append((descriptor, component, (info.st_dev, info.st_ino, info.st_mode)))
                if (not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                        or (index < len(components) - 1 and not stat.S_ISDIR(info.st_mode))):
                    raise RuntimeError("Fixture target contains a link, chain or special file")
                descriptor = child
            for parent, name, identity in names:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Fixture target check exceeded its time bound")
                after = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if identity != (after.st_dev, after.st_ino, after.st_mode):
                    raise FileNotFoundError("Fixture target changed during validation")
        finally:
            for descriptor in reversed(descriptors):
                os.close(descriptor)
    else:
        observed = []
        for path in reversed((target, *target.parents)):
            if time.monotonic() >= deadline:
                raise RuntimeError("Fixture target check exceeded its time bound")
            info = path.lstat()
            if (getattr(info, "st_file_attributes", 0) & 0x400
                    or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                    or (path != target and not stat.S_ISDIR(info.st_mode))):
                raise RuntimeError("Fixture target contains a link, chain or special file")
            observed.append((path, (info.st_dev, info.st_ino, info.st_mode)))
        for path, identity in observed:
            if time.monotonic() >= deadline:
                raise RuntimeError("Fixture target check exceeded its time bound")
            info = path.lstat()
            if identity != (info.st_dev, info.st_ino, info.st_mode):
                raise FileNotFoundError("Fixture target changed during validation")


class FixtureLinkCharge:
    st_mode = stat.S_IFREG
    st_size = FIXTURE_LINK_BYTES


def fixture_link_charge(namespace, path, info, target, deadline, *, windows=False):
    if not 0 <= info.st_size <= FIXTURE_LINK_BYTES:
        raise RuntimeError("Fixture link metadata exceeds its byte bound")
    parts = fixture_target_parts(namespace, path, target, windows=windows)
    ordinary_fixture_target(namespace, parts, deadline)
    return FixtureLinkCharge()


def linux_scan_entries(root, root_info, deadline, *, visit=None, fixture_root=None):
    """Read metadata relative to held directory descriptors, never link targets.

    DrvFS absolute-path resolution repeats every ancestor lookup per file. Held
    descriptors also prevent a renamed directory from redirecting traversal.
    """
    if root.resolve() != root.absolute():
        raise RuntimeError("Qualification output directory escape is forbidden")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    def identity(info):
        return info.st_dev, info.st_ino
    def walk(descriptor, depth, relative=()):
        if depth > MAX_SCAN_DEPTH:
            raise RuntimeError("Qualification storage scan exceeded its directory depth bound")
        with os.scandir(descriptor) as entries:
            for entry in entries:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Qualification storage scan exceeded its entry/time bound")
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode) and fixture_root is not None:
                    if visit is not None:
                        raise RuntimeError("Runtime hashing cannot accept fixture links")
                    path = root.joinpath(*relative, entry.name)
                    if not path.is_relative_to(fixture_root):
                        raise RuntimeError("Qualification output link is outside the fixture namespace")
                    target = os.readlink(entry.name, dir_fd=descriptor)
                    charge = fixture_link_charge(fixture_root, path, info, target, deadline)
                    after = os.stat(entry.name, dir_fd=descriptor, follow_symlinks=False)
                    if ((info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns)
                            != (after.st_dev, after.st_ino, after.st_mode, after.st_size, after.st_mtime_ns)):
                        raise FileNotFoundError("Fixture link changed during validation")
                    yield charge
                    continue
                if visit is not None:
                    visit(descriptor, entry.name, relative + (entry.name,), info)
                yield info
                if stat.S_ISDIR(info.st_mode):
                    if depth >= MAX_SCAN_DEPTH:
                        raise RuntimeError("Qualification storage scan exceeded its directory depth bound")
                    child = os.open(entry.name, flags, dir_fd=descriptor)
                    try:
                        if identity(os.fstat(child)) != identity(info):
                            raise FileNotFoundError("Directory changed during qualification storage scan")
                        yield from walk(child, depth + 1, relative + (entry.name,))
                        named = os.stat(entry.name, dir_fd=descriptor, follow_symlinks=False)
                        if not stat.S_ISDIR(named.st_mode):
                            raise RuntimeError("Qualification directory became a link or non-directory")
                        if identity(named) != identity(info):
                            raise FileNotFoundError("Directory moved during qualification storage scan")
                    finally:
                        os.close(child)
    descriptor = os.open(root, flags)
    try:
        if identity(os.fstat(descriptor)) != identity(root_info):
            raise RuntimeError("Qualification root identity changed before scanning")
        yield from walk(descriptor, 0)
        if root.resolve() != root.absolute() or identity(root.lstat()) != identity(root_info):
            raise RuntimeError("Qualification root identity changed while scanning")
    finally:
        os.close(descriptor)


class ScanDirectoryIdentityChanged(FileNotFoundError):
    """A directory observation disagreed with its previously observed identity."""


class ScanDirectoryEnumerationIncomplete(RuntimeError):
    """An advertised directory could not be accounted for by the walk."""


def _validated_scan_directory(directory_path, deadline):
    if time.monotonic() >= deadline:
        raise RuntimeError("Qualification storage scan exceeded its entry/time bound")
    before = directory_path.lstat()
    if not stat.S_ISDIR(before.st_mode) or getattr(before, "st_file_attributes", 0) & 0x400:
        raise RuntimeError("Qualification output directory must be ordinary and not a link")
    resolved = directory_path.resolve(strict=True)
    # Recheck a real identity: Windows DirEntry metadata has zero device/inode.
    # realpath can also retain an extended prefix when its directory vanishes.
    after = directory_path.lstat()
    if not stat.S_ISDIR(after.st_mode) or getattr(after, "st_file_attributes", 0) & 0x400:
        raise RuntimeError("Qualification output directory must be ordinary and not a link")
    if (before.st_dev, before.st_ino, before.st_mode) != (after.st_dev, after.st_ino, after.st_mode):
        raise ScanDirectoryIdentityChanged("Qualification output directory changed during validation")
    if resolved != directory_path.absolute():
        raise RuntimeError("Qualification output directory escape is forbidden")
    return after.st_dev, after.st_ino, after.st_mode


@lru_cache(maxsize=1)
def _windows_directory_query():
    """Cache immutable API binding only, never a handle or directory result."""
    import ctypes
    from ctypes import wintypes
    if os.name != "nt":
        raise RuntimeError("Observed directory enumeration requires native Windows")
    function = ctypes.WinDLL("kernel32", use_last_error=True).GetFileInformationByHandleEx
    function.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    function.restype = wintypes.BOOL
    return function


def _windows_directory_records(descriptor, deadline):
    """FILE_ID_EXTD_DIR_INFO from the opened directory, never a reopened path."""
    import ctypes
    import msvcrt
    query = _windows_directory_query()
    handle = msvcrt.get_osfhandle(descriptor)
    buffer_bytes, header_bytes, first = 16384, 88, True
    while True:
        if time.monotonic() >= deadline:
            raise RuntimeError("Qualification storage scan exceeded its entry/time bound")
        buffer = ctypes.create_string_buffer(buffer_bytes)
        if not query(handle, 20 if first else 19, buffer, buffer_bytes):
            error = ctypes.get_last_error()
            if error == 18:  # ERROR_NO_MORE_FILES; all other errors refuse.
                return
            raise ctypes.WinError(error)
        first = False
        raw, offset = buffer.raw, 0
        while True:
            if time.monotonic() >= deadline:
                raise RuntimeError("Qualification storage scan exceeded its entry/time bound")
            if offset + header_bytes > buffer_bytes:
                raise RuntimeError("Invalid observed directory metadata")
            next_offset, _, _, _, _, _, size, _, attributes, name_bytes, _, _ = struct.unpack_from("<IIqqqqqqIIII", raw, offset)
            end = offset + header_bytes + name_bytes
            if (size < 0 or not name_bytes or name_bytes % 2 or end > buffer_bytes
                    or next_offset and (next_offset % 8 or next_offset < header_bytes + name_bytes
                                       or offset + next_offset + header_bytes > buffer_bytes)):
                raise RuntimeError("Invalid observed directory metadata")
            name = raw[offset + header_bytes:end].decode("utf-16-le", errors="strict")
            file_id = int.from_bytes(raw[offset + 72:offset + 88], "little")
            if name not in {".", ".."}:
                if not file_id or any(part in name for part in ("/", "\\", "\0", ":")):
                    raise RuntimeError("Invalid observed directory entry")
                mode = stat.S_IFDIR if attributes & 0x10 else stat.S_IFCHR if attributes & 0x40 else stat.S_IFREG
                yield name, SimpleNamespace(st_mode=mode, st_size=size, st_file_attributes=attributes, st_ino=file_id)
            if not next_offset:
                break
            offset += next_offset


def _observed_scan_entries(root, deadline, directory_opener, include_relative_parts=False):
    """Retain every enumerated entry's no-follow metadata, never missing-path zeroes.

    Windows supplies file metadata in handle-bound directory records. Reopening
    names loses this observation if Chromium removes a cache file meanwhile.
    Charge the observation even after deletion. This is a complete bounded
    traversal, not an atomic tree snapshot. Directory disappearance, changes,
    unreadable metadata and incomplete enumeration still invalidate the scan.
    """
    def walk(directory, depth, expected=None, relative=()):
        if depth > MAX_SCAN_DEPTH:
            raise RuntimeError("Qualification storage scan exceeded its directory depth bound")
        identity = _validated_scan_directory(directory, deadline)
        if expected is not None and identity[:2] != expected:
            raise FileNotFoundError("Qualification child directory changed after enumeration")
        descriptor = directory_opener(directory, directory=True)
        try:
            opened = os.fstat(descriptor)
            if ((opened.st_dev, opened.st_ino, opened.st_mode) != identity
                    or getattr(opened, "st_file_attributes", 0) & 0x400):
                raise FileNotFoundError("Qualification directory handle identity changed")
            for name, info in _windows_directory_records(descriptor, deadline):
                if time.monotonic() >= deadline:
                    raise RuntimeError("Qualification storage scan exceeded its entry/time bound")
                parts = relative + (name,) if include_relative_parts else ()
                yield (parts, info) if include_relative_parts else info
                # The consumer refuses links and special files before resuming;
                # neither this iterator nor a permissive caller follows them.
                if stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400:
                    yield from walk(directory / name, depth + 1, (opened.st_dev, info.st_ino), parts)
            finished = os.fstat(descriptor)
            if ((finished.st_dev, finished.st_ino, finished.st_mode) != identity
                    or getattr(finished, "st_file_attributes", 0) & 0x400
                    or _validated_scan_directory(directory, deadline) != identity):
                raise FileNotFoundError("Qualification output directory changed during enumeration")
        finally:
            os.close(descriptor)
    yield from walk(Path(root), 0)


class LiveDirectoryReadError(Exception):
    """A Windows directory enumeration failed inside an explicitly live scan."""
    def __init__(self, error):
        super().__init__(str(error))
        self.error = error

    def wait_for_retry(self, attempt, deadline):
        delay = .1 * (attempt + 1)
        if attempt >= 2 or time.monotonic() + delay >= deadline:
            raise self.error from None
        time.sleep(delay)
        if time.monotonic() >= deadline:
            raise self.error from None


def portable_scan_entries(root, deadline, *, fixture_root=None, fixture_link_reader=None, retain_file_metadata=False,
                          directory_opener=None, include_relative_parts=False, live_windows=False):
    if type(include_relative_parts) is not bool or (include_relative_parts and retain_file_metadata is not True):
        raise ValueError("Relative entry parts require observed file metadata")
    if retain_file_metadata:
        if fixture_root is not None or fixture_link_reader is not None or not callable(directory_opener):
            raise ValueError("Observed metadata scans require a directory opener and forbid fixture links")
        yield from _observed_scan_entries(root, deadline, directory_opener, include_relative_parts)
        return
    def failed(error):
        if live_windows and sys.platform == "win32" and getattr(error, "winerror", None) in (5, 32, 33):
            raise LiveDirectoryReadError(error) from error
        raise error
    pending = {Path(root): None} if live_windows else None
    for directory, children, names in os.walk(root, followlinks=False, onerror=failed):
        directory_path = Path(directory)
        identity = _validated_scan_directory(directory_path, deadline)
        if pending is not None:
            if directory_path not in pending:
                raise ScanDirectoryEnumerationIncomplete("Qualification directory was not observed in its parent")
            expected = pending.pop(directory_path)
            if expected is not None and identity[:2] != expected:
                raise ScanDirectoryIdentityChanged("Qualification child directory changed after enumeration")
        child_count = len(children)
        for index, name in enumerate(children + names):
            if time.monotonic() >= deadline:
                raise RuntimeError("Qualification storage scan exceeded its entry/time bound")
            path = directory_path / name
            info = path.lstat()
            if live_windows and stat.S_ISDIR(info.st_mode) and index >= child_count:
                # walk() can treat a failed is_dir() as a file and omit its subtree.
                raise ScanDirectoryEnumerationIncomplete("Qualification output directory was not scheduled for enumeration")
            if pending is not None and stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400:
                pending[path] = (info.st_dev, info.st_ino)
            if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400) and fixture_root is not None:
                if not path.is_relative_to(fixture_root):
                    raise RuntimeError("Qualification output link is outside the fixture namespace")
                if os.name != "nt" or getattr(info, "st_reparse_tag", None) != 0xA000001D or fixture_link_reader is None:
                    raise RuntimeError("Fixture link requires the approved Windows LX metadata reader")
                target = fixture_link_reader(path, info)
                charge = fixture_link_charge(fixture_root, path, info, target, deadline, windows=True)
                after = path.lstat()
                if ((info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_reparse_tag)
                        != (after.st_dev, after.st_ino, after.st_mode, after.st_size, after.st_mtime_ns, after.st_reparse_tag)):
                    raise FileNotFoundError("Fixture link changed during validation")
                if name in children:
                    children.remove(name)  # LX metadata is never a descent root.
                yield charge
            else:
                yield info
    if pending:
        # A child replaced by a reparse point can be silently pruned by walk().
        raise ScanDirectoryEnumerationIncomplete("Qualification output directory enumeration was incomplete")


def measure_owned_root(root, *, on_observed=None, on_live_failure=None,
                       fixture_root=None, fixture_link_reader=None, live_deadline=None):
    """Conservative bytes from a complete scan; partial walks never admit growth."""
    root = Path(root)
    if not root.is_absolute():
        raise RuntimeError("Qualification storage root must be absolute")
    fixture_root = fixture_namespace(root, fixture_root)
    lock_budget = 16 if live_deadline is None else max(0, min(16, live_deadline - time.monotonic()))
    if not _MEASUREMENT_LOCK.acquire(timeout=lock_budget):
        raise RuntimeError("Qualification storage measurement remained busy")
    deadline, observed = time.monotonic() + 15, 0
    if live_deadline is not None:
        deadline = min(deadline, live_deadline)
    live_windows = live_deadline is not None and sys.platform == "win32"
    initial_root = None

    def report_live_failure(reason, attempt):
        if live_windows and on_live_failure is not None:
            try:
                on_live_failure({"format": "particle-live-storage-scan-failure/1", "reasonCode": reason,
                                 "attempts": attempt + 1, "highWaterBytes": observed})
            except Exception:
                # A caller's observer cannot replace the scanner refusal.
                pass

    try:
        for attempt in range(3):
            total, entries = 0, 0
            try:
                if live_windows and time.monotonic() >= deadline:
                    raise RuntimeError("Qualification storage scan exceeded its entry/time bound")
                root_info = root.lstat()
                if not stat.S_ISDIR(root_info.st_mode) or getattr(root_info, "st_file_attributes", 0) & 0x400:
                    raise RuntimeError("Qualification root must be an ordinary directory")
                if live_windows:
                    if initial_root is None:
                        initial_root = root_info
                    elif not os.path.samestat(initial_root, root_info):
                        report_live_failure("directory-identity-changed", attempt)
                        raise RuntimeError("Qualification root changed between storage scan attempts")
                iterator = (linux_scan_entries(root, root_info, deadline, fixture_root=fixture_root) if sys.platform == "linux"
                    else portable_scan_entries(root, deadline, fixture_root=fixture_root, fixture_link_reader=fixture_link_reader,
                                               live_windows=live_windows))
                try:
                    for info in iterator:
                        entries += 1
                        if entries > 100_000 or time.monotonic() >= deadline:
                            raise RuntimeError("Qualification storage scan exceeded its entry/time bound")
                        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                            raise RuntimeError("Qualification output link is forbidden")
                        if stat.S_ISREG(info.st_mode):
                            total += info.st_size
                            observed = max(observed, total)
                        elif not stat.S_ISDIR(info.st_mode):
                            raise RuntimeError("Qualification output must contain only regular files and directories")
                finally:
                    iterator.close()
                if live_windows and _validated_scan_directory(root, deadline) != (initial_root.st_dev, initial_root.st_ino, initial_root.st_mode):
                    report_live_failure("directory-identity-changed", attempt)
                    raise RuntimeError("Qualification root changed during storage scan")
                if time.monotonic() >= deadline:
                    raise RuntimeError("Qualification storage scan exceeded its entry/time bound")
                return max(observed, total)
            except LiveDirectoryReadError as error:
                try:
                    error.wait_for_retry(attempt, deadline)
                except OSError as failure:
                    if failure is error.error:
                        report_live_failure({
                            5: "directory-access-denied",
                            32: "directory-sharing-violation",
                            33: "directory-lock-violation",
                        }.get(getattr(failure, "winerror", None), "directory-unavailable"), attempt)
                    raise
            except ScanDirectoryEnumerationIncomplete:
                report_live_failure("directory-enumeration-incomplete", attempt)
                raise
            except FileNotFoundError as error:
                if attempt == 2 or time.monotonic() >= deadline:
                    if isinstance(error, ScanDirectoryIdentityChanged):
                        reason = "directory-identity-changed"
                    elif error.errno == errno.ENOENT or getattr(error, "winerror", None) in (2, 3):
                        reason = "path-missing"
                    else:
                        reason = "path-unavailable"
                    report_live_failure(reason, attempt)
                    raise RuntimeError("Qualification storage scan could not complete after three bounded attempts") from None
    finally:
        try:
            if on_observed is not None:
                on_observed(observed)
        finally:
            _MEASUREMENT_LOCK.release()


def admission_arguments(parser, *, project=False):
    if project:
        parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--coordinator", type=Path, required=True,
                        help="Absolute path to the canonical project's existing ProjectCoordinator module")
    parser.add_argument("--owned-worker", action="store_true", help=argparse.SUPPRESS)


def admitted_run(args, script, purpose):
    """Acquire real admission, then release a worker only after job attachment.

    This local qualification runner deliberately supports native Windows only.
    A Windows job does not own Linux processes launched through WSL.
    """
    if os.name != "nt":
        raise RuntimeError("This coordinator requires native Windows process ownership; WSL is unsupported")
    if (not args.project.is_absolute() or args.project.resolve() != SOURCE.parent.resolve()
            or not args.root.is_absolute() or not args.root.resolve().is_relative_to(SOURCE / "work")
            or not args.coordinator.is_absolute()):
        raise RuntimeError("Canonical project, an owned Masterserver/work root, and absolute coordinator are required")
    lease_path = args.project / ".cache" / "codex-storage-producer.lock"
    if args.owned_worker:
        import msvcrt
        gate = sys.stdin.buffer.readline(4097)
        if len(gate) > 4096 or not gate.endswith(b"\n"):
            raise RuntimeError("Missing bounded supervisor admission gate")
        gate = json.loads(gate)
        with lease_path.open("r+b", buffering=0) as source:
            # Byte zero is the actual locked region. Windows denies reads that
            # overlap it, so inspect only the coordinator's JSON after that byte.
            source.seek(1)
            state = source.read(4097)
            if len(state) > 4096 or not state.startswith(b"{"):
                raise RuntimeError("Invalid active project lease")
            source.seek(0)
            try:
                msvcrt.locking(source.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                    raise RuntimeError("Unable to verify the held project lock") from error
            else:
                msvcrt.locking(source.fileno(), msvcrt.LK_UNLCK, 1)
                raise RuntimeError("The parent no longer holds the project producer lock")
        state = json.loads(state)
        expected = {"pid": os.getppid(), "purpose": purpose, "project": str(args.project.resolve()),
                    "root": str(args.root.resolve()), "plannedBytes": args.budget_bytes,
                    "lease": state.get("lease")}
        if (gate != expected or state.get("state") != "active" or state.get("pid") != os.getppid()
                or state.get("purpose") != purpose or not isinstance(state.get("project"), str)
                or os.path.normcase(state["project"]) != os.path.normcase(expected["project"])
                or state.get("logical_growth_limit") != args.budget_bytes):
            raise RuntimeError("Worker admission does not match its live parent lease")
        print("QUORUM_WORKER_ADMITTED", flush=True)
        return None

    specification = importlib.util.spec_from_file_location("particle_quorum_project_coordinator", args.coordinator)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    sys.path.insert(0, str(args.project))
    from tools.testing_platform.execution import ProcessTree
    with module.ProjectCoordinator(args.project, purpose) as coordinator:
        coordinator.external_preflight = True
        coordinator.metadata_workers, coordinator.metadata_batch_size = 8, 32
        coordinator.preflight_extra_roots = (args.root,)
        process = tree = reader = None
        cleanup, outcome = True, "not-started"
        tail = collections.deque(maxlen=16)
        overflow, ready, reader_error = threading.Event(), threading.Event(), []
        try:
            print("Shared producer lease acquired; complete storage admission starting.", flush=True)
            coordinator.admit(0, planned_bytes=args.budget_bytes)
            tree = ProcessTree()
            environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1")
            process = subprocess.Popen([sys.executable, "-B", str(script), *sys.argv[1:], "--owned-worker"],
                cwd=SOURCE, env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
            cleanup = False
            tree.attach(process)
            def drain():
                total = 0
                try:
                    first = process.stdout.readline(4097)
                    total += len(first)
                    if first == b"QUORUM_WORKER_ADMITTED\r\n" or first == b"QUORUM_WORKER_ADMITTED\n":
                        ready.set()
                    else:
                        tail.append(first)
                    while chunk := process.stdout.read1(4096):
                        total += len(chunk)
                        if total > 2000000:
                            overflow.set()
                            return
                        tail.append(chunk)
                except BaseException as error:
                    reader_error.append(error)
                    overflow.set()
            reader = threading.Thread(target=drain, daemon=True)
            reader.start()
            gate = {"pid": os.getpid(), "purpose": purpose, "project": str(args.project.resolve()),
                    "root": str(args.root.resolve()), "plannedBytes": args.budget_bytes,
                    "lease": coordinator.state["lease"]}
            process.stdin.write((json.dumps(gate) + "\n").encode())
            process.stdin.flush()
            process.stdin.close()
            # Keep lease metadata stable while the child reads the gate. The
            # coordinator's background accounting continues; check() starts
            # writing fresh lease timestamps only after this acknowledgement.
            ready_deadline = time.monotonic() + 10
            while not ready.wait(0.05) and process.poll() is None and time.monotonic() < ready_deadline:
                pass
            if not ready.is_set():
                raise RuntimeError("Owned worker did not acknowledge its parent-held admission")
            deadline, next_progress = time.monotonic() + args.seconds, time.monotonic() + 20
            while process.poll() is None:
                if time.monotonic() >= deadline or overflow.is_set():
                    raise RuntimeError("Owned job duration/output limit or output reader failure")
                coordinator.check()
                if time.monotonic() >= next_progress:
                    print("Owned quorum job running; project quota and process tree monitored.", flush=True)
                    next_progress = time.monotonic() + 20
                time.sleep(0.5)
            outcome = "complete" if process.returncode == 0 else "failed"
        finally:
            if tree is not None:
                tree.close(process)
                cleanup = True
            if reader is not None:
                reader.join(timeout=10)
                cleanup = cleanup and not reader.is_alive() and not reader_error
            if tail:
                print(b"".join(tail).decode(errors="replace")[-8000:], flush=True)
            coordinator.finish(cleanup, outcome=outcome)
        return 0 if outcome == "complete" else 1

class Supervisor:
    def __init__(self, root, ceiling, seconds, *, fixture_root=None, fixture_link_reader=None):
        self.root, self.ceiling, self.deadline = root, ceiling, time.monotonic() + seconds
        self.fixture_root, self.fixture_link_reader = fixture_root, fixture_link_reader
        self.processes, self.logs, self.peak = [], {}, 0
        self.lock, self.closed, self.failure = threading.Lock(), threading.Event(), None
        self.measurement_lock, self.measurement = threading.Lock(), None
        self.monitor = threading.Thread(target=self.watch, daemon=True)
        self.monitor.start()

    def measure(self):
        def observed(total):
            self.peak = max(self.peak, total)
        total = measure_owned_root(self.root, on_observed=observed,
            fixture_root=getattr(self, "fixture_root", None), fixture_link_reader=getattr(self, "fixture_link_reader", None))
        if hasattr(self, "measurement_lock"):
            with self.measurement_lock:
                self.measurement = {"bytes": total, "completed": time.monotonic()}
        return total

    def quota_snapshot(self):
        """A complete, fresh native measurement for an admitted child witness."""
        self.check()
        with self.measurement_lock:
            value = dict(self.measurement or {})
        now = time.monotonic()
        if (self.closed.is_set() or not self.monitor.is_alive() or not value
                or not 0 <= now - value["completed"] <= 5
                or value["bytes"] >= self.ceiling or now >= self.deadline
                or shutil.disk_usage(self.root).free < 20000000000):
            raise RuntimeError("Native quota witness is missing, stale or outside its limits")
        return {**value, "peak": self.peak, "remaining_ms": int((self.deadline - now) * 1000)}

    def watch(self):
        try:
            while not self.closed.wait(0.1):
                if self.measure() >= self.ceiling or time.monotonic() >= self.deadline or shutil.disk_usage(self.root).free < 20000000000:
                    raise RuntimeError("Qualification storage, time or free-space limit reached")
        except Exception as error:
            self.failure = error
            self.stop_all()

    def check(self):
        if self.failure:
            raise self.failure

    def spawn(self, arguments, *, environment=None):
        self.check()
        options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        process = subprocess.Popen(arguments, cwd=SOURCE, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **options)
        with self.lock:
            self.processes.append(process)
            self.logs[process.pid] = collections.deque(maxlen=16)
        def drain():
            while chunk := process.stdout.read1(4096):
                self.logs[process.pid].append(chunk)
        reader = threading.Thread(target=drain, daemon=True)
        process.qualification_reader = reader
        reader.start()
        return process

    def stop(self, process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)

    def stop_all(self):
        with self.lock:
            values = list(self.processes)
        for process in values:
            if process.poll() is None:
                process.terminate()
        for process in values:
            self.stop(process)

    def finish(self):
        self.closed.set()
        try:
            self.stop_all()
        finally:
            self.monitor.join(timeout=16)
        if self.monitor.is_alive():
            raise RuntimeError("Qualification storage monitor did not finish its bounded scan")
        try:
            retained = self.measure()
        except Exception as error:
            if self.failure is not None:
                raise self.failure from error
            raise
        self.check()
        if retained >= self.ceiling or time.monotonic() >= self.deadline or shutil.disk_usage(self.root).free < 20000000000:
            raise RuntimeError("Qualification final storage, time or free-space limit reached")
        return retained


