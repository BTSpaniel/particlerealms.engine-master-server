# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Validation subprocesses: gated ownership, bounded memory output, wall deadline.

This does not admit storage growth. The caller still needs the shared project
coordinator and aggregate quota supervisor before running a growing test.
"""
import math
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

TAIL_BYTES = 65_536
OUTPUT_BYTES = 2_000_000


class OutputTail:
    def __init__(self):
        self.data, self.received = bytearray(), 0
        self.lock = threading.Lock()

    def feed(self, chunk):
        if not isinstance(chunk, bytes) or len(chunk) > 4096:
            raise ValueError("Output reader requires chunks of at most 4096 bytes")
        with self.lock:
            self.received = min(OUTPUT_BYTES + 1, self.received + len(chunk))
            self.data.extend(chunk)
            if len(self.data) > TAIL_BYTES:
                del self.data[:-TAIL_BYTES]
            return self.received <= OUTPUT_BYTES

    def text(self):
        with self.lock:
            return self.data.decode("utf-8", errors="replace")


class BoundedProcess:
    def __init__(self, command, *, cwd, env=None, timeout, native_observer=False, observe_output=None):
        if not command or not math.isfinite(timeout) or not 0 < timeout <= 1800:
            raise ValueError("A command and a finite 0..1800 second deadline are required")
        if type(native_observer) is not bool or (observe_output is not None and not callable(observe_output)):
            raise ValueError("Invalid native observer options")
        if native_observer:
            _native_observer_command(command, env)
        elif observe_output is not None:
            raise ValueError("An output observer requires the explicit native mode")
        # This exact development-tool dependency is included in release archives.
        sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
        from tools.testing_platform.execution import ProcessTree
        self.tree, self.process = ProcessTree(), None
        self.tail, self.failure = OutputTail(), None
        self.done, self.fault = threading.Event(), threading.Event()
        self.close_lock = threading.Lock()
        self.closed, self.reader, self.watcher = False, None, None
        self.native_observer, self.observe_output = native_observer, observe_output
        self.input_lock = threading.Lock()
        self.deadline = time.monotonic() + timeout
        try:
            options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
            self.process = subprocess.Popen(
                [sys.executable, "-B", str(Path(__file__).resolve()),
                 "--owned-exec-native-observer" if native_observer else "--owned-exec", *command],
                cwd=cwd, env=dict(os.environ if env is None else env, PYTHONDONTWRITEBYTECODE="1"),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, start_new_session=os.name != "nt",
                **options,
            )
            self.tree.attach(self.process)
            self.reader = threading.Thread(target=self._read, daemon=True)
            self.watcher = threading.Thread(target=self._watch, daemon=True)
            self.reader.start()
            self.watcher.start()
            self.process.stdin.write(b"1")
            self.process.stdin.flush()
            if not native_observer:
                self.process.stdin.close()
        except BaseException:
            self.close()
            raise

    def _fail(self, reason):
        if self.failure is None:
            self.failure = reason
        self.fault.set()

    def _read(self):
        try:
            while True:
                chunk = self.process.stdout.read1(4096)
                if not chunk:
                    return
                if not self.tail.feed(chunk):
                    self._fail("Subprocess exceeded its 2 MB output bound")
                    return
                if self.observe_output is not None:
                    self.observe_output(chunk)
        except (OSError, ValueError) as error:
            self._fail(f"Subprocess output reader failed: {type(error).__name__}")

    def _stop_tree(self):
        with self.close_lock:
            if self.closed:
                return
            try:
                self.tree.close(self.process)
            finally:
                self.closed = True

    def _watch(self):
        try:
            while not self.done.is_set():
                if self.fault.is_set():
                    break
                remaining = self.deadline - time.monotonic()
                if remaining <= 0:
                    self._fail("Subprocess exceeded its absolute wall deadline")
                    break
                self.done.wait(min(0.05, remaining))
            if self.fault.is_set():
                self._stop_tree()
        except BaseException as error:
            self._fail(f"Subprocess tree cleanup failed: {type(error).__name__}")

    def poll(self):
        if self.failure:
            return 124 if "deadline" in self.failure else 125
        return self.process.poll()

    @property
    def returncode(self):
        return self.poll()

    def check(self):
        if self.failure:
            raise RuntimeError(self.failure)
        if self.process.poll() is not None:
            raise RuntimeError(f"Background subprocess exited with code {self.process.returncode}")

    def output(self):
        suffix = "\n" + self.failure + "\n" if self.failure else ""
        return self.tail.text() + suffix

    def send_native_observer(self, frame):
        """One bounded private request; the caller enforces one outstanding reply."""
        if not self.native_observer or type(frame) is not bytes or not 1 <= len(frame) <= 512 or not frame.endswith(b"\n"):
            raise ValueError("Invalid native observer request frame")
        with self.input_lock:
            self.check()
            if self.closed or self.process.stdin.closed:
                raise RuntimeError("Native observer input is closed")
            self.process.stdin.write(frame)
            self.process.stdin.flush()

    def wait(self):
        while self.poll() is None:
            self.done.wait(0.02)
        self.close()
        return self.returncode

    def close(self):
        self.done.set()
        if self.native_observer and self.process is not None and self.process.stdin is not None:
            # Closing the private pipe also wakes the child's observer. No
            # arbitrary shutdown command is exposed by this transport.
            with self.input_lock:
                try:
                    self.process.stdin.close()
                except (OSError, ValueError):
                    # A dead reader may fail the implicit final flush. Owned
                    # tree cleanup must still run, including on that path.
                    pass
        cleanup_error = None
        try:
            self._stop_tree()
        except BaseException as error:
            cleanup_error = error
            self._fail(f"Subprocess tree cleanup failed: {type(error).__name__}")
        finally:
            if self.watcher is not None:
                self.watcher.join(timeout=11)
            if self.reader is not None:
                self.reader.join(timeout=2)
            if self.reader is not None and self.reader.is_alive():
                self._fail("Subprocess output pipe remained open after tree cleanup")
            elif self.process is not None and self.process.stdout is not None:
                self.process.stdout.close()
        if cleanup_error is not None:
            raise cleanup_error
        if self.watcher is not None and self.watcher.is_alive():
            raise RuntimeError("Subprocess cleanup watcher did not finish")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


def run_bounded(command, *, cwd, timeout, env=None):
    with BoundedProcess(command, cwd=cwd, env=env, timeout=timeout) as process:
        code = process.wait()
        return subprocess.CompletedProcess(command, code, process.output(), "")


def _native_observer_command(command, environment):
    root = Path(__file__).resolve().parents[2]
    expected = [sys.executable, "-B", str(root / "tests/load/server_process.py"), "--serve", "--port"]
    if (not isinstance(command, (list, tuple)) or list(command[:5]) != expected
            or len(command) not in (12, 13) or command[6] != "--gate" or command[8] != "--transport-concurrency"
            or command[-1] != "--native-observer" or not isinstance(environment, dict)
            or not environment.get("PARTICLE_NATIVE_SOURCE_CHALLENGE")):
        raise ValueError("Native observer is restricted to the owned server")
    if (len(command) == 12 and command[10] != "--memory-only"
            or len(command) == 13 and command[10] != "--durable-wallet-root"):
        raise ValueError("Native observer requires a guarded native server profile")


def _owned_exec(command, *, native_observer=False):
    # No target code executes until its parent attaches the OS-owned tree.
    if native_observer:
        # The parent supplies a plain child-environment dictionary. In the real
        # helper process Python exposes those same values through os._Environ;
        # normalize this owned mapping without broadening the validator.
        _native_observer_command(command, dict(os.environ))
    gate = os.read(sys.stdin.fileno(), 1) if native_observer else sys.stdin.buffer.read(1)
    if not command or gate != b"1":
        raise RuntimeError("Subprocess ownership gate was not granted")
    if os.name == "nt":
        # The CRT exec path can hang with redirected handles on Windows.
        # The child inherits the already attached Job Object before it runs.
        raise SystemExit(subprocess.call(command, stdin=sys.stdin.fileno() if native_observer else subprocess.DEVNULL,
                                        creationflags=subprocess.CREATE_NO_WINDOW))
    os.execvpe(command[0], command, os.environ)


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in {"--owned-exec", "--owned-exec-native-observer"}:
        raise SystemExit("This helper is launched only by BoundedProcess")
    _owned_exec(sys.argv[2:], native_observer=sys.argv[1] == "--owned-exec-native-observer")
