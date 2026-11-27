# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Opt-in Linux coturn integration qualification; bounded, isolated, no downloads.

This source does nothing on import. Running it requires verified absolute binary
paths, the project's existing producer lock, a successful storage preflight and
an explicit loopback-only qualification exception. Production config is read only.
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from typing import Callable, NamedTuple

from turn_probe import TurnProbe

MASTER = Path(__file__).resolve().parents[3]
ROOT_FORMAT = "particle-turn-qualification-root/1"
MAX_BYTES = 4 * 1024 * 1024
LOG_BYTES = 64 * 1024
EPHEMERAL = {"turn.conf", "turn.pid", "turn.sqlite", "turn.sqlite-journal", "turn.sqlite-wal", "turn.sqlite-shm", "test-cert.pem", "test-key.pem"}
RETAINED = {"owner.json", "latest-success.json", "latest-failure.json", "latest-failure.log"}
ADMITTED_PHASE = "coturn-qualification"


class AdmittedTurnContext(NamedTuple):
    """Internal adapter created only by an explicitly authorized parent phase.

    The parent callback validates its gate, phase authorization, frozen sources,
    canonical admission, worker ancestry and live heartbeat. This adapter does
    not acquire a lock or turn environment variables into an admission grant.
    """
    root: Path
    project: Path
    process_group: int
    deadline: float
    admission_check: Callable[[str], bool]

    def require_phase(self, phase):
        if phase != ADMITTED_PHASE or not callable(self.admission_check):
            raise RuntimeError("TURN phase was not explicitly authorized")
        try:
            authorized = self.admission_check(phase)
        except Exception as error:
            raise RuntimeError("Parent TURN admission is unavailable") from error
        if authorized is not True:
            raise RuntimeError("Parent did not authorize the TURN phase")
        if (sys.platform != "linux" or type(self.process_group) is not int
                or self.process_group <= 1 or os.getpgrp() != self.process_group
                or self.process_group == os.getpid()):
            raise RuntimeError("TURN qualification is outside its parent-owned phase group")
        if (type(self.deadline) not in (int, float) or not math.isfinite(self.deadline)
                or self.deadline <= time.monotonic()):
            raise RuntimeError("Parent TURN deadline ended")
        return self


def checked_path(value, *, file=False):
    path = Path(value)
    if not path.is_absolute() or path.resolve() != path or any(char.isspace() for char in str(path)):
        raise ValueError("Use an absolute resolved path without whitespace or symlink components")
    if file and (not path.is_file() or path.is_symlink()):
        raise ValueError("Verified input file is missing or is a symlink")
    return path


def verify_binary(path, digest):
    path = checked_path(path, file=True)
    if re.fullmatch(r"[0-9a-f]{64}", digest or "") is None:
        raise ValueError("An externally verified SHA-256 is required for every binary")
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            checksum.update(chunk)
    if checksum.hexdigest() != digest:
        raise ValueError("Installed binary does not match its externally verified checksum")
    return str(path)


def validate_ports(port, tls, peer, low, high):
    values = [port, tls, peer, low, high]
    if any(type(value) is not int or not 1024 <= value <= 65535 for value in values):
        raise ValueError("Qualification uses only unprivileged local ports")
    if len({port, tls, peer}) != 3 or not 3 <= high - low <= 15 or any(low <= value <= high for value in (port, tls, peer)):
        raise ValueError("Listeners/peer must be distinct from the bounded relay range")


def relay_counts(output, minimum):
    totals = re.findall(r"tot_send_msgs\s*=\s*(\d+)\s*,\s*tot_recv_msgs\s*=\s*(\d+)", output)
    if not totals:
        raise RuntimeError("Verified turnutils build did not emit supported final packet totals")
    sent, received = map(int, totals[-1])
    if sent < minimum or received != sent:
        raise RuntimeError("TURN relay did not echo every qualification packet")
    return {"sentPackets": sent, "receivedPackets": received}


class OwnedProcess:
    def __init__(self, argv, *, cwd, deadline, inherited_group=None, max_seconds=120):
        if (type(max_seconds) is not int or not 1 <= max_seconds <= 900
                or inherited_group is not None and max_seconds > 120):
            raise ValueError("Only an outer admitted phase can extend the bounded guardian lifetime")
        self.deadline, self.tail, self.total, self.overflow = deadline, bytearray(), 0, False
        if inherited_group is not None and (type(inherited_group) is not int or inherited_group <= 1
                                            or inherited_group != os.getpgrp()):
            raise ValueError("Inherited process group does not match the admitted phase")
        self.inherited_group = inherited_group
        environment = {**os.environ, "TMPDIR": str(cwd), "PYTHONDONTWRITEBYTECODE": "1"}
        guarded = [sys.executable, "-B", str(Path(__file__).with_name("turn_child.py")), str(os.getpid()),
                   str(min(max_seconds, max(0.1, deadline - time.monotonic()))),
                   *(["--outer-phase"] if max_seconds > 120 else []),
                   *(["--inherit-group", str(inherited_group)] if inherited_group is not None else []), *argv]
        self.process = subprocess.Popen(guarded, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=inherited_group is None)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        while True:
            chunk = self.process.stdout.read(4096)
            if not chunk:
                break
            self.total += len(chunk)
            self.tail.extend(chunk)
            if len(self.tail) > LOG_BYTES:
                del self.tail[:-LOG_BYTES]
            if self.total > 1024 * 1024:
                self.overflow = True
                self.kill()
                break

    def kill(self):
        if self.process.poll() is None:
            try:
                if self.inherited_group is None:
                    os.killpg(self.process.pid, signal.SIGKILL)
                else:
                    self.process.kill()
            except ProcessLookupError:
                pass

    def wait(self, check=lambda: None):
        while self.process.poll() is None:
            check()
            if time.monotonic() >= self.deadline:
                self.kill()
                raise RuntimeError("Qualification subprocess exceeded its duration limit")
            time.sleep(0.05)
        self.reader.join(timeout=2)
        if self.overflow or self.reader.is_alive():
            raise RuntimeError("Qualification subprocess exceeded its output limit")
        return self.process.returncode, self.tail.decode("utf-8", errors="replace")

    def close(self):
        if self.process.poll() is None:
            try:
                if self.inherited_group is None:
                    os.killpg(self.process.pid, signal.SIGTERM)
                else:
                    self.process.terminate()
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.kill()
            except ProcessLookupError:
                pass
        self.process.wait(timeout=3)
        self.reader.join(timeout=2)
        self.process.stdout.close()


def root_files(root, project):
    if root.exists():
        if root.is_symlink() or not root.is_dir() or root.stat().st_uid != os.getuid():
            raise ValueError("Qualification root must be owned by this user")
        entries = list(root.iterdir())
        if any(item.is_symlink() or not item.is_file() or item.name not in EPHEMERAL | RETAINED for item in entries):
            raise ValueError("Qualification root contains unowned entries; nothing was removed")
        if entries:
            marker = root / "owner.json"
            if not marker.is_file() or marker.stat().st_size > 1024 or json.loads(marker.read_text()) != {"format": ROOT_FORMAT, "project": str(project)}:
                raise ValueError("Qualification root belongs to another producer/project")
        if any(item.name in EPHEMERAL for item in entries):
            raise ValueError("Previous qualification left live/unfinished files; verify their owner before retrying")


def generate_certificate(root):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256()))
    (root / "test-key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (root / "test-cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def configuration(root, args, secret, *, overlap_secret=None):
    production = (MASTER / "coturn/turnserver.conf.example").read_text(encoding="utf-8")
    denied = [line for line in production.splitlines() if line.startswith("denied-peer-ip=")]
    if not denied or any("allow-loopback-peers" == line.strip() for line in production.splitlines()):
        raise ValueError("Production private-peer restriction template is missing or weakened")
    entries = [f"listening-port={args.port}", f"tls-listening-port={args.tls_port}", "listening-ip=127.0.0.1", "relay-ip=127.0.0.1",
        f"min-port={args.relay_min}", f"max-port={args.relay_max}", "realm=particle-local-qualification", "server-name=localhost",
        "use-auth-secret", f"static-auth-secret={secret}",
        *([f"static-auth-secret={overlap_secret}"] if overlap_secret is not None else []),
        f"cli-password={secret}", "fingerprint", "user-quota=2", "total-quota=8",
        "max-bps=65536", "bps-capacity=262144", "max-allocate-timeout=5", "relay-threads=1",
        "no-tcp-relay", "no-dtls", "no-tlsv1", "no-tlsv1_1", "no-rfc5780", "no-multicast-peers", "no-cli",
        "no-dynamic-ip-list", "no-dynamic-realms", "log-file=stdout", "simple-log",
        f"userdb={root / 'turn.sqlite'}", f"pidfile={root / 'turn.pid'}", f"cert={root / 'test-cert.pem'}", f"pkey={root / 'test-key.pem'}",
        *denied, "denied-peer-ip=127.0.0.0-127.255.255.255",
        # This exception exists only in the caller-owned, loopback-bound test config.
        "allow-loopback-peers", "allowed-peer-ip=127.0.0.1"]
    return "\n".join(entries) + "\n"


def redact_credentials(text, values):
    for value in sorted({item for item in values if isinstance(item, str) and item}, key=len, reverse=True):
        text = text.replace(value, "[ephemeral-secret-redacted]")
    return text


def issue_overlap_credentials(port, old_secret, new_secret, redactions):
    """Exercise real provider ring selection without advancing the wall clock."""
    from app.turn import LegacyTurnProvider
    if old_secret == new_secret:
        raise ValueError("Rotation qualification needs two distinct ephemeral secrets")
    now = int(time.time())
    entries = [{"id": "old", "secret": old_secret, "activatesAt": now - 600, "expiresAt": now + 600},
               {"id": "new", "secret": new_secret, "activatesAt": now + 600, "expiresAt": now + 1200}]
    config = SimpleNamespace(turn_provider="coturn", turn_ttl_seconds=300, turn_shared_secret="",
        turn_shared_secrets_json=json.dumps(entries), turn_username_prefix="qualification",
        turn_urls_json=json.dumps([f"turn:127.0.0.1:{port}?transport=udp"]))
    provider = LegacyTurnProvider(config, require_shared_secret=True)
    packets = {}
    for key_id in ("old", "new"):
        if key_id == "new":
            entries[1]["activatesAt"] = int(time.time()) - 1
            config.turn_shared_secrets_json = json.dumps(entries)
        packet = asyncio.run(provider.issue("qualification"))
        credentials = packet["iceServers"][0]
        redactions.extend((credentials["username"], credentials["credential"]))
        if (type(packet.get("expiresAt")) is not int or packet["expiresAt"] <= int(time.time()) + 120
                or not credentials["username"].startswith(f"{packet['expiresAt']}:qualification-{key_id}-")):
            raise RuntimeError("Provider did not issue the expected valid rotation-ring credentials")
        packets[key_id] = packet
    if packets["old"]["iceServers"][0]["credential"] == packets["new"]["iceServers"][0]["credential"]:
        raise RuntimeError("Rotation credentials unexpectedly match")
    return provider, packets


def check_root_limit(root):
    total = 0
    for path in root.iterdir():
        if path.is_symlink() or not path.is_file() or path.name not in EPHEMERAL | RETAINED:
            raise RuntimeError("Unexpected qualification output path; stopping owned processes")
        total += path.stat().st_size
    if total > MAX_BYTES:
        raise RuntimeError("Qualification root exceeded its aggregate storage limit")


def _validate_run(args):
    if sys.platform != "linux" or not args.test_only_loopback_exception:
        raise ValueError("Requires Linux and explicit --test-only-loopback-exception")
    if os.geteuid() == 0:
        raise ValueError("Run local qualification as a dedicated non-root user")
    root, project = checked_path(args.run_root), checked_path(args.project)
    binaries = {name: verify_binary(getattr(args, name), getattr(args, name + "_sha256")) for name in ("turnserver", "uclient", "peer")}
    validate_ports(args.port, args.tls_port, args.peer_port, args.relay_min, args.relay_max)
    if not root.parent.is_dir() or not project.is_dir() or not 1 <= args.messages <= 1024 or not 64 <= args.payload_bytes <= 1200:
        raise ValueError("Invalid project/root or packet budget")
    if not 10 <= args.interval_ms <= 1000 or args.messages * args.interval_ms * 3 > 60000:
        raise ValueError("Packet pacing must fit the 120-second overall deadline")
    root_files(root, project)
    return root, project, binaries


def _is_wsl():
    return "microsoft" in os.uname().release.lower()


def run(args):
    if sys.platform == "linux" and _is_wsl():
        raise RuntimeError("Standalone WSL TURN qualification cannot acquire the canonical Windows project lease; use the admitted Windows parent TURN phase")
    root, project, binaries = _validate_run(args)
    import fcntl
    lock = checked_path(args.producer_lock, file=True)
    preflight = checked_path(args.storage_preflight, file=True)
    with lock.open("r+") as coordinator:
        fcntl.flock(coordinator, fcntl.LOCK_EX | fcntl.LOCK_NB)
        admission = OwnedProcess([sys.executable, "-B", str(preflight), "--project", str(project),
            "--planned-bytes", str(MAX_BYTES), "--root", str(root)], cwd=root.parent, deadline=time.monotonic() + 120)
        try:
            status, _ = admission.wait()
            if status:
                raise RuntimeError("Storage preflight rejected or could not complete admission")
        finally:
            admission.close()
        return _run_core(args, root, project, binaries)


def run_admitted(args, context):
    """Python-only entry for a separately admitted Windows-parent TURN phase.

    Never call this from the parent worker itself: the existing phase runner
    launches a guarded child group, whose descendants remain in that group.
    There is intentionally no command-line or environment admission bypass.
    """
    if not isinstance(context, AdmittedTurnContext):
        raise RuntimeError("A checked parent TURN phase context is required")
    context.require_phase(ADMITTED_PHASE)
    admitted_root = checked_path(context.root)
    expected_project = checked_path(context.project)
    root, project = checked_path(args.run_root), checked_path(args.project)
    if project != expected_project or root == admitted_root or not root.is_relative_to(admitted_root):
        raise RuntimeError("TURN project or output root differs from parent admission")
    for name in ("turnserver", "uclient", "peer"):
        binary = checked_path(getattr(args, name), file=True)
        if binary == admitted_root or not binary.is_relative_to(admitted_root):
            raise RuntimeError("TURN binary is outside the admitted root")
    root, project, binaries = _validate_run(args)
    return _run_core(args, root, project, binaries, inherited_group=context.process_group,
        parent_deadline=context.deadline, admission_check=lambda: context.require_phase(ADMITTED_PHASE))


def _run_core(args, root, project, binaries, *, inherited_group=None, parent_deadline=None, admission_check=lambda: None):
    """Run only after native admission or explicit parent phase validation."""
    import resource
    admission_check()
    root_files(root, project)
    previous_umask = os.umask(0o077)
    root.mkdir(mode=0o700, exist_ok=True)
    os.chmod(root, 0o700)
    (root / "owner.json").write_text(json.dumps({"format": ROOT_FORMAT, "project": str(project)}))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (262144, 262144))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    processes, checks = [], []
    deadline = min(time.monotonic() + 120, parent_deadline) if parent_deadline is not None else time.monotonic() + 120
    secret, overlap_secret = secrets.token_hex(32), secrets.token_hex(32)
    redactions = [secret, overlap_secret]
    success, failure = False, None
    stop = threading.Event()
    def supervise():
        while not stop.wait(0.1):
            try:
                admission_check()
                check_root_limit(root)
                if time.monotonic() >= deadline or sum(item.total for item in processes) > 2 * 1024 * 1024:
                    raise RuntimeError("Qualification runtime/output limit reached")
            except (OSError, RuntimeError):
                for item in tuple(processes):
                    item.kill()
                stop.set()
    watcher = threading.Thread(target=supervise, daemon=True)
    watcher.start()
    def health():
        admission_check()
        check_root_limit(root)
        if stop.is_set() or time.monotonic() >= deadline:
            raise RuntimeError("Qualification supervisor stopped the run")
    def start(argv, *, persistent=False):
        admission_check()
        item = OwnedProcess(argv, cwd=root, deadline=deadline if persistent else min(deadline, time.monotonic() + 30), inherited_group=inherited_group)
        processes.append(item)
        return item
    try:
        generate_certificate(root)
        (root / "turn.conf").write_text(configuration(root, args, secret, overlap_secret=overlap_secret), encoding="utf-8")
        turn_server = start([binaries["turnserver"], "-c", str(root / "turn.conf")], persistent=True)
        start([binaries["peer"], "-L", "127.0.0.1", "-p", str(args.peer_port)], persistent=True)
        sys.path.insert(0, str(MASTER))
        provider, rotation_packets = issue_overlap_credentials(args.port, secret, overlap_secret, redactions)
        credentials = rotation_packets["old"]["iceServers"][0]
        ready_until = time.monotonic() + 8
        while True:
            health()
            probe = TurnProbe(args.port, credentials["username"], credentials["credential"])
            try:
                if probe.allocate() is not None:
                    raise RuntimeError("Fresh provider credentials did not allocate")
                if probe.permission("127.0.0.1", args.peer_port) is not None:
                    raise RuntimeError("Explicit local echo-peer exception was not applied")
                for private in ("127.0.0.2", "10.0.0.1", "169.254.169.254"):
                    if probe.permission(private, args.peer_port) != 403:
                        raise RuntimeError("Private peer permission was not explicitly rejected")
                checks.append({"case": "private-peer-restriction", "status": "passed"})
                break
            except (TimeoutError, ConnectionRefusedError):
                if time.monotonic() >= ready_until:
                    raise RuntimeError("Isolated coturn did not become ready")
                time.sleep(0.1)
            finally:
                probe.close()
        expired = asyncio.run(provider.issue("qualification", now=int(time.time()) - 360))["iceServers"][0]
        redactions.extend((expired["username"], expired["credential"]))
        probe = TurnProbe(args.port, expired["username"], expired["credential"])
        try:
            if probe.allocate() != 401:
                raise RuntimeError("Expired provider credentials were not rejected")
            checks.append({"case": "expired-rest-credentials", "status": "passed"})
        finally:
            probe.close()
        context = ssl.create_default_context(cafile=str(root / "test-cert.pem"))
        with socket.create_connection(("127.0.0.1", args.tls_port), timeout=2) as plain:
            with context.wrap_socket(plain, server_hostname="localhost") as secure:
                if secure.version() not in {"TLSv1.2", "TLSv1.3"}:
                    raise RuntimeError("TLS version is below the production floor")
        for label, flags, port in (("udp-relay", [], args.port), ("tcp-client-udp-relay", ["-t"], args.port),
                                   ("tls-client-udp-relay", ["-t", "-S", "-E", str(root / "test-cert.pem")], args.tls_port)):
            health()
            key_id = "old" if label == "udp-relay" else "new"
            packet = rotation_packets[key_id]
            credentials = packet["iceServers"][0]
            if packet["expiresAt"] <= int(time.time()) or turn_server.process.poll() is not None:
                raise RuntimeError("Rotation credentials expired or the original coturn process ended")
            started = time.monotonic()
            process = start([binaries["uclient"], *flags, "-c", "-X", "-m", "1", "-n", str(args.messages),
                "-l", str(args.payload_bytes), "-z", str(args.interval_ms), "-L", "127.0.0.1", "-e", "127.0.0.1",
                "-r", str(args.peer_port), "-p", str(port), "-u", credentials["username"], "-w", credentials["credential"], "127.0.0.1"])
            status, output = process.wait(health)
            if status:
                raise RuntimeError(f"{label} turnutils exited unsuccessfully")
            counts = relay_counts(output, args.messages)
            if turn_server.process.poll() is not None:
                raise RuntimeError("The original coturn process ended during rotation traffic")
            checks.append({"case": label, "status": "passed", **counts,
                           "durationSeconds": round(time.monotonic() - started, 3)})
            if label in {"udp-relay", "tls-client-udp-relay"}:
                checks.append({"case": "secret-rotation-old-overlap" if key_id == "old" else "secret-rotation-new-active",
                    "status": "passed", "credentialKeyId": key_id, "activeKeyId": "new", "transportCase": label,
                    "sameServerProcess": True, **counts})
        health()
        success = True
    except Exception as error:
        failure = redact_credentials(str(error), redactions)[:512]
    finally:
        stop.set()
        watcher.join(timeout=2)
        for item in reversed(processes):
            try:
                item.close()
            except Exception as error:
                success = False
                failure = redact_credentials("Owned TURN child cleanup failed: " + str(error), redactions)[:512]
        if not success:
            tail = b"\n".join(bytes(item.tail) for item in processes)[-LOG_BYTES:].decode("utf-8", errors="replace")
            tail = redact_credentials(tail, redactions)
            (root / "latest-failure.log").write_bytes(tail.encode("utf-8")[-LOG_BYTES:])
        for name in EPHEMERAL:
            path = root / name
            if path.is_symlink():
                raise RuntimeError("Owned output became a symlink; refusing cleanup")
            if path.is_file():
                path.unlink()
        result = {"format": "particle-local-turn-qualification/1", "status": "passed" if success else "failed",
            "scope": "loopback-only-high-ports", "tls443Qualified": False, "restrictiveNetworkQualified": False,
            "checks": checks, "error": failure, "binarySha256": {name: getattr(args, name + "_sha256") for name in binaries},
            "limits": {"durationSeconds": 120, "allocations": 8, "bytesPerSecondPerDirection": 262144,
                       "rootBytes": MAX_BYTES, "retainedFailureLogBytes": LOG_BYTES}}
        (root / ("latest-success.json" if success else "latest-failure.json")).write_text(json.dumps(result, indent=2), encoding="utf-8")
        os.umask(previous_umask)
    print(json.dumps({"status": result["status"], "checks": len(checks), "result": str(root / ("latest-success.json" if success else "latest-failure.json"))}))
    return 0 if success else 1


def parser():
    value = argparse.ArgumentParser(description=__doc__)
    for name in ("run-root", "project", "producer-lock", "storage-preflight"):
        value.add_argument("--" + name, required=True)
    for name in ("turnserver", "uclient", "peer"):
        value.add_argument("--" + name, required=True)
        value.add_argument("--" + name + "-sha256", required=True)
    value.add_argument("--test-only-loopback-exception", action="store_true")
    for name, default in (("port", 53580), ("tls-port", 53581), ("peer-port", 53582),
                          ("relay-min", 53600), ("relay-max", 53615), ("messages", 12), ("payload-bytes", 256), ("interval-ms", 20)):
        value.add_argument("--" + name, type=int, default=default)
    return value


if __name__ == "__main__":
    try:
        raise SystemExit(run(parser().parse_args()))
    except (ValueError, RuntimeError, OSError) as error:
        print(f"TURN qualification did not complete: {error}", file=sys.stderr)
        raise SystemExit(1)
