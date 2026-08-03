# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Run the frozen local gates and write a source-bound, secret-free receipt."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

from release_common import (
    EMBEDDED_RUNTIME_BROWSER_GATE_NAME,
    EMBEDDED_RUNTIME_BROWSER_PASS_LINE,
    ENDPOINT_R7_BROWSER_GATE_NAME,
    ENDPOINT_R7_BROWSER_PASS_LINE,
    NO_TURN_BROWSER_GATE_NAME,
    NO_TURN_BROWSER_PASS_LINE,
    REPO_ROOT,
    TEST_RECEIPT_FORMAT,
    client_source_evidence,
    current_source_inventory,
)


ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def _run(
    name: str,
    command: list[str],
    timeout: float,
    *,
    required_output: str | None = None,
) -> dict:
    started = dt.datetime.now(dt.timezone.utc)
    try:
        completed = subprocess.run(
            command,
            cwd=REPO_ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return_code = completed.returncode
        output = completed.stdout + completed.stderr
    except subprocess.TimeoutExpired as exc:
        return_code = 124
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        output = stdout + stderr + f"\nTimed out after {timeout:g} seconds.\n"
    output = ANSI_ESCAPE.sub("", output)
    result = {
        "name": name,
        "command": command,
        "returnCode": return_code,
        "durationSeconds": round((dt.datetime.now(dt.timezone.utc) - started).total_seconds(), 3),
        "output": output[-32_768:],
    }
    if required_output is not None:
        result["requiredOutput"] = required_output
        if return_code == 0 and required_output not in output.splitlines():
            result["returnCode"] = 1
            result["output"] += (
                "\nRequired release-gate output was not observed: "
                f"{required_output}\n"
            )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Record Realm Network V3 local release gates")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--gate-duration", type=float, default=20.0)
    parser.add_argument("--pytest-timeout", type=float, default=300.0)
    parser.add_argument("--browser-timeout", type=float, default=180.0)
    parser.add_argument("--gate-timeout", type=float, default=180.0)
    args = parser.parse_args()
    if args.gate_duration < 10:
        parser.error("--gate-duration must be at least 10 seconds")
    if args.output.exists():
        parser.error("--output already exists; receipts are immutable")

    _, before_digest = current_source_inventory()
    commands = [
        _run(
            "masterserver-pytest",
            [sys.executable, "-m", "pytest", "Masterserver/tests", "-q"],
            args.pytest_timeout,
        ),
        _run(
            "mesh-evidence-pytest",
            [sys.executable, "-m", "pytest", "tests/network/test_mesh_evidence.py", "-q"],
            args.pytest_timeout,
        ),
        _run(
            "live-v3-browser-gate",
            [sys.executable, "tests/network/run_local_v3_browser_gate.py"],
            args.browser_timeout,
        ),
        _run(
            EMBEDDED_RUNTIME_BROWSER_GATE_NAME,
            [
                sys.executable,
                "tests/network/run_realm_browser_tests.py",
                "tests/network/particle-network-v3-runtime-test.html",
                "tests/network/realm/realm-syscall-contracts.test.html",
                "--timeout-ms",
                "60000",
            ],
            args.browser_timeout,
            required_output=EMBEDDED_RUNTIME_BROWSER_PASS_LINE,
        ),
        _run(
            ENDPOINT_R7_BROWSER_GATE_NAME,
            [
                sys.executable,
                "tests/network/run_realm_browser_tests.py",
                "tests/network/particle-endpoint-r7-runtime-test.html",
                "--timeout-ms",
                "30000",
            ],
            args.browser_timeout,
            required_output=ENDPOINT_R7_BROWSER_PASS_LINE,
        ),
        _run(
            NO_TURN_BROWSER_GATE_NAME,
            [
                sys.executable,
                "tests/network/run_realm_browser_tests.py",
                "tests/network/no-turn-browser-test.html",
                "--timeout-ms",
                "30000",
            ],
            args.browser_timeout,
            required_output=NO_TURN_BROWSER_PASS_LINE,
        ),
        _run(
            "post-cutover-local-smoke",
            [
                sys.executable,
                "Masterserver/deployment/realm-network-v3/run_local_post_deploy_smoke.py",
                "--duration",
                "6",
            ],
            args.browser_timeout,
        ),
        _run(
            "local-v3-128-gate",
            [
                sys.executable,
                "tests/network/run_local_v3_128_gate.py",
                "--clients",
                "128",
                "--duration",
                str(args.gate_duration),
            ],
            args.gate_timeout,
        ),
    ]
    _, after_digest = current_source_inventory()
    client_records, client_digest = client_source_evidence()
    unchanged = before_digest == after_digest
    passed = unchanged and all(item["returnCode"] == 0 for item in commands)
    receipt = {
        "format": TEST_RECEIPT_FORMAT,
        "createdAt": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "result": "pass" if passed else "fail",
        "sourceDigest": after_digest,
        "sourceUnchangedDuringTests": unchanged,
        "clientSourceEvidence": client_records,
        "clientSourceDigest": client_digest,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "commands": commands,
        "physicalPiContacted": False,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Realm Network V3 test receipt: {receipt['result'].upper()}")
    print(f"Source digest: {after_digest}")
    print(f"Receipt: {args.output.resolve()}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
