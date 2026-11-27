# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bounded local readiness wait, including the issuer's restart quiet period."""
import argparse
import http.client
import math
from pathlib import Path
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from app.http_deadline import abort_connection

MAX_READY_SECONDS = 210.0
WARMUP_REASON = "relay-authority-startup-quarantine"
HEADER_BYTES, HEADER_LINE_BYTES = 16384, 4096


class BoundedHeaderReader:
    def __init__(self, source):
        self.source, self.received = source, 0

    def readline(self, limit=-1):
        cap = min(HEADER_LINE_BYTES + 1, HEADER_BYTES + 1 - self.received)
        if limit >= 0:
            cap = min(cap, limit)
        if cap <= 0:
            raise http.client.HTTPException("Readiness headers exceed their byte bound")
        line = self.source.readline(cap)
        self.received += len(line)
        if len(line) > HEADER_LINE_BYTES or self.received > HEADER_BYTES:
            raise http.client.HTTPException("Readiness headers exceed their byte bound")
        return line

    def __getattr__(self, name):
        return getattr(self.source, name)


class BoundedResponse(http.client.HTTPResponse):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fp = BoundedHeaderReader(self.fp)


def readiness_attempt(parsed, seconds):
    # Literal loopback avoids DNS and proxies. HTTPConnection does not follow
    # redirects. Its socket timeout alone cannot stop slow-progress headers.
    host = "127.0.0.1" if parsed.hostname == "localhost" else parsed.hostname
    if host not in {"127.0.0.1", "::1"} or not math.isfinite(seconds) or not 0 < seconds <= 2:
        raise ValueError("Readiness attempt requires literal loopback and at most two seconds")
    connection = http.client.HTTPConnection(host, parsed.port or 80, timeout=seconds)
    # A timer may close the socket between the deadline check and send().
    # Never let HTTPConnection silently reopen it after that one-shot abort.
    connection.auto_open = 0
    connection.response_class = BoundedResponse
    deadline, response = time.monotonic() + seconds, None
    abort = threading.Timer(seconds, abort_connection, args=(connection,))
    abort.daemon = True
    abort.start()
    try:
        connection.connect()
        if time.monotonic() >= deadline:
            raise TimeoutError("Readiness request exceeded its absolute deadline")
        connection.request("GET", "/readyz", headers={"Connection": "close"})
        response = connection.getresponse()
        if time.monotonic() >= deadline:
            raise TimeoutError("Readiness request exceeded its absolute deadline")
        return response.status, {key: response.getheader(key, "") for key in ("Retry-After", "X-Particle-Readiness-Reasons")}
    finally:
        abort.cancel()
        if response is not None:
            response.close()
        connection.close()


def warmup_delay(status, headers):
    reasons = str(headers.get("X-Particle-Readiness-Reasons", ""))[:512].split(",")
    if status != 503 or WARMUP_REASON not in reasons:
        return 0.25, None
    retry = str(headers.get("Retry-After", ""))
    remaining = min(150, int(retry)) if len(retry) <= 3 and retry.isdigit() else 1
    return min(5.0, max(0.25, float(remaining))), remaining


def wait_ready(base_url, *, process=None, timeout=MAX_READY_SECONDS):
    parsed = urllib.parse.urlsplit(base_url)
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1", "localhost"}
            or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}):
        raise ValueError("Readiness wait requires a loopback HTTP base URL")
    if not math.isfinite(timeout) or not 0 < timeout <= MAX_READY_SECONDS:
        raise ValueError("Readiness timeout must be positive and at most 210 seconds")
    deadline, last_error, last_bucket = time.monotonic() + timeout, "no response", None
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            raise RuntimeError(f"Local server exited with code {process.returncode}")
        delay = 0.25
        remaining = max(0.001, deadline - time.monotonic())
        try:
            status, headers = readiness_attempt(parsed, min(2.0, remaining))
            if status == 204:
                return
            delay, warmup = warmup_delay(status, headers)
            last_error = f"HTTP {status}: {str(headers.get('X-Particle-Readiness-Reasons', ''))[:512]}"
            if warmup is not None and warmup // 30 != last_bucket:
                print(f"Relay authority startup quarantine: {warmup} seconds remaining.", flush=True)
                last_bucket = warmup // 30
        except (OSError, http.client.HTTPException) as error:
            last_error = str(error)[:512]
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(delay, remaining))
    raise RuntimeError(f"Local server did not become ready within {timeout:g} seconds: {last_error}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--timeout", type=float, default=MAX_READY_SECONDS)
    arguments = parser.parse_args()
    wait_ready(arguments.base_url, timeout=arguments.timeout)
