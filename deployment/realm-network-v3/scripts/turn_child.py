# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Linux qualification subprocess guardian; no shell, no files, one owned group."""

import ctypes
import os
import signal
import sys
import time


def main():
    expected_parent, seconds = int(sys.argv[1]), float(sys.argv[2])
    command = sys.argv[3:]
    outer_phase = command[:1] == ["--outer-phase"]
    if outer_phase:
        command = command[1:]
    inherited_group = None
    if command[:1] == ["--inherit-group"]:
        if len(command) < 3:
            return 125
        inherited_group, command = int(command[1]), command[2:]
    if (sys.platform != "linux" or not 0 < seconds <= (900 if outer_phase else 120)
            or outer_phase and inherited_group is not None or not command or not os.path.isabs(command[0])):
        return 125
    if os.getppid() != expected_parent:
        return 125
    libc = ctypes.CDLL(None, use_errno=True)
    if inherited_group is not None:
        if inherited_group <= 1 or os.getpgrp() != inherited_group or inherited_group == os.getpid():
            return 125
        # The admitted phase's guardian supplies the absolute duration and
        # parent-heartbeat kill. Do not escape its PGID with another session.
        # exec retains this PID, so ordinary cleanup targets only this child;
        # parent final cleanup still accounts for every descendant in the group.
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != expected_parent:
            return 125
        os.execv(command[0], command)
        return 125
    if os.getpgrp() != os.getpid():
        return 125
    def stop_group(*_):
        os.killpg(os.getpgrp(), signal.SIGKILL)
    signal.signal(signal.SIGTERM, stop_group)
    signal.signal(signal.SIGINT, stop_group)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0:
        return 125
    if os.getppid() != expected_parent:
        stop_group()
    guardian = os.getpid()
    child = os.fork()
    if child == 0:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != guardian:
            os._exit(125)
        os.execv(command[0], command)
    deadline = time.monotonic() + seconds
    while True:
        ended, status = os.waitpid(child, os.WNOHANG)
        if ended:
            code = os.waitstatus_to_exitcode(status)
            return code if code >= 0 else 128 - code
        if time.monotonic() >= deadline or os.getppid() != expected_parent:
            stop_group()
        time.sleep(0.05)


if __name__ == "__main__":
    raise SystemExit(main())
