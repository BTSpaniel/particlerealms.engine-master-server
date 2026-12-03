# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

import asyncio
import hashlib
import os
import sys

import pytest

if sys.platform == "linux":
    import fcntl
else:
    fcntl = None

from settlement.contracts import SettlementError
from settlement import quorum_node
from settlement.quorum_config import verify_comet_binary


pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="The production quorum launcher is Linux-only")


def _binary(directory, name="comet", content=b"approved-comet-binary"):
    directory.mkdir(mode=0o700, exist_ok=True)
    path = directory / name
    path.write_bytes(content)
    path.chmod(0o700)
    return path, hashlib.sha256(content).hexdigest()


def test_verified_binary_survives_path_replacement_and_is_sealed(tmp_path):
    binary, digest = _binary(tmp_path / "trusted")
    descriptor = verify_comet_binary(binary, digest)
    try:
        os.replace(binary, binary.with_suffix(".approved"))
        binary.write_bytes(b"replacement")
        binary.chmod(0o700)
        assert hashlib.sha256(os.pread(descriptor, 1024, 0)).hexdigest() == digest
        required = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
        assert fcntl.fcntl(descriptor, fcntl.F_GET_SEALS) & required == required
        with pytest.raises(OSError):
            os.pwrite(descriptor, b"changed", 0)
    finally:
        os.close(descriptor)


def test_binary_verification_rejects_symlinks_and_writable_paths(tmp_path):
    binary, digest = _binary(tmp_path / "trusted")
    link = binary.with_name("linked-comet")
    link.symlink_to(binary)
    with pytest.raises(SettlementError):
        verify_comet_binary(link, digest)

    writable = tmp_path / "writable"
    candidate, candidate_digest = _binary(writable)
    writable.chmod(0o777)
    try:
        with pytest.raises(SettlementError, match="quorum-binary-path-permissions"):
            verify_comet_binary(candidate, candidate_digest)
    finally:
        writable.chmod(0o700)

    binary.chmod(0o722)
    with pytest.raises(SettlementError, match="quorum-binary-permissions"):
        verify_comet_binary(binary, digest)


def test_both_comet_commands_use_the_authenticated_descriptor(monkeypatch):
    calls = []

    async def spawn(*arguments, **options):
        calls.append((arguments, options))
        return len(calls)

    monkeypatch.setattr(quorum_node.asyncio, "create_subprocess_exec", spawn)

    async def check():
        assert await quorum_node._start_verified_comet(41, "version", stdout="pipe") == 1
        assert await quorum_node._start_verified_comet(41, "start", "--home", "/state") == 2

    asyncio.run(check())
    assert [arguments for arguments, _ in calls] == [
        ("/proc/self/fd/41", "version"),
        ("/proc/self/fd/41", "start", "--home", "/state"),
    ]
    assert [options["pass_fds"] for _, options in calls] == [(41,), (41,)]
