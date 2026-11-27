# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Exercise the complete post-cutover smoke against an ephemeral local V3 node."""

from __future__ import annotations

import argparse
import math
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from release_common import REPO_ROOT
from wait_ready import MAX_READY_SECONDS, wait_ready
from bounded_process import BoundedProcess, run_bounded


MASTERSERVER_ROOT = REPO_ROOT / "Masterserver"
SMOKE = MASTERSERVER_ROOT / "deployment" / "realm-network-v3" / "scripts" / "post_deploy_smoke.py"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _write_signing_key(path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    path.chmod(0o600)


def _wait_ready(base_url: str, process: subprocess.Popen, timeout: float = MAX_READY_SECONDS) -> None:
    wait_ready(base_url, process=process, timeout=timeout)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the full local Realm Network V3 post-cutover smoke")
    parser.add_argument("--duration", type=float, default=6.0)
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--ready-timeout", type=float, default=MAX_READY_SECONDS)
    args = parser.parse_args()
    if args.duration < 6:
        parser.error("--duration must be at least 6 seconds")
    if not math.isfinite(args.timeout) or not 0 < args.timeout <= 120 or not math.isfinite(args.ready_timeout) or not 0 < args.ready_timeout <= MAX_READY_SECONDS:
        parser.error("--timeout must be 1..120 seconds and --ready-timeout positive and at most 210 seconds")
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    websocket_url = f"ws://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="realm-v3-post-cutover-smoke-") as temporary:
        temp = Path(temporary)
        key_file = temp / "node-signing-key.pem"
        _write_signing_key(key_file)
        environment = os.environ.copy()
        environment.update({
            "PYTHONPATH": str(MASTERSERVER_ROOT),
            "PARTICLE_SIGNING_KEY_FILE": str(key_file),
            "PARTICLE_REQUIRE_CONFIGURED_SIGNING_KEY": "true",
            "PARTICLE_ADVERTISE_V3": "true",
            "PARTICLE_V3_ATLAS_ENABLED": "true",
            "PARTICLE_PUBLIC_BASE_URL": base_url,
            "PARTICLE_PUBLIC_V1_WS_URL": websocket_url + "/v1/ws",
            "PARTICLE_PUBLIC_WS_URL": websocket_url + "/v2/ws",
            "PARTICLE_PUBLIC_V3_WS_URL": websocket_url + "/v3/ws",
            "PARTICLE_PUBLIC_STATE_SSE_URL": base_url + "/_api/state-channels/v1",
            "PARTICLE_STATE_SSE": "true",
            "PARTICLE_TURN_DISABLED": "true",
            "PARTICLE_READINESS_REQUIRE_TURN": "false",
            "PARTICLE_METRICS_TOKEN": "temporary-loopback-metrics-token-32-bytes",
        })
        with BoundedProcess(
                [
                    sys.executable, "-m", "uvicorn", "app.main:app",
                    "--host", "127.0.0.1", "--port", str(port),
                    "--no-access-log", "--log-level", "warning",
                    "--ws", "websockets", "--ws-max-size", "65536", "--ws-max-queue", "16",
                ],
                cwd=MASTERSERVER_ROOT,
                env=environment,
                timeout=args.ready_timeout + args.timeout + 10,
            ) as process:
            try:
                _wait_ready(base_url, process, args.ready_timeout)
                completed = run_bounded(
                    [
                        sys.executable, str(SMOKE),
                        "--bundle-root", str(REPO_ROOT),
                        "--base-url", base_url,
                        "--signing-key-file", str(key_file),
                        "--expect-v3", "true",
                        "--expect-atlas", "true",
                        "--expect-turn-mode", "disabled",
                        "--duration", str(args.duration),
                    ],
                    cwd=REPO_ROOT,
                    env=environment,
                    timeout=args.timeout,
                )
                if completed.stdout:
                    print(completed.stdout, end="")
                if completed.returncode != 0:
                    if completed.stderr:
                        print(completed.stderr, file=sys.stderr, end="")
                    print(process.output(), file=sys.stderr)
                    return 1
                process.check()
                print("Local post-cutover orchestration: PASS (ephemeral loopback only; no Pi contacted)")
                return 0
            finally:
                process.close()
                if process.failure:
                    raise RuntimeError(process.failure)


if __name__ == "__main__":
    raise SystemExit(main())
