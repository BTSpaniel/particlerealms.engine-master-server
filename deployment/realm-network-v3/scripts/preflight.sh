#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

# Read-only Raspberry Pi release preflight. This script deliberately contains
# no filesystem or service mutation. Run it with sudo so it can inspect the
# external signing key without exposing key material.
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
DEFAULT_BUNDLE_ROOT="$(readlink -f -- "$SCRIPT_DIR/../../../..")"
BUNDLE_ROOT="$DEFAULT_BUNDLE_ROOT"
EXPECTED_VERSION=""
TURN_MODE=""
CURRENT_ROOT="/opt/particle-masterserver"
ENV_FILE="/etc/particle-masterserver.env"
KEY_ROOT="/etc/particle-masterserver"

usage() {
    printf '%s\n' "Usage: sudo bash preflight.sh [--bundle-root PATH] --version VERSION --turn-mode disabled|cloudflare|legacy"
}

while (($#)); do
    case "$1" in
        --bundle-root)
            (($# >= 2)) || { usage >&2; exit 2; }
            BUNDLE_ROOT="$2"
            shift 2
            ;;
        --version)
            (($# >= 2)) || { usage >&2; exit 2; }
            EXPECTED_VERSION="$2"
            shift 2
            ;;
        --turn-mode)
            (($# >= 2)) || { usage >&2; exit 2; }
            TURN_MODE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

[[ -n "$EXPECTED_VERSION" ]] || { usage >&2; exit 2; }
[[ "$EXPECTED_VERSION" =~ ^[0-9][A-Za-z0-9._-]{0,63}$ ]] || { printf '%s\n' 'Preflight: FAIL: invalid version' >&2; exit 1; }
[[ "$TURN_MODE" == "disabled" || "$TURN_MODE" == "cloudflare" || "$TURN_MODE" == "legacy" ]] || { usage >&2; exit 2; }
[[ "$(id -u)" -eq 0 ]] || { printf '%s\n' 'Preflight: FAIL: run with sudo/root for read-only key inspection' >&2; exit 1; }

pass() { printf 'Preflight: PASS: %s\n' "$1"; }
fail() { printf 'Preflight: FAIL: %s\n' "$1" >&2; exit 1; }
env_value() {
    local key="$1"
    awk -F= -v wanted="$key" '$1 == wanted { sub(/^[^=]*=/, ""); print; found++ } END { if (found != 1) exit 1 }' "$ENV_FILE"
}

for command in awk curl df grep python3 readlink stat systemctl timeout tr uname ss; do
    command -v "$command" >/dev/null 2>&1 || fail "required command is unavailable: $command"
done
pass "required OS commands are present"

BUNDLE_ROOT="$(readlink -f -- "$BUNDLE_ROOT")"
[[ -d "$BUNDLE_ROOT" ]] || fail "bundle root does not exist"
VERIFY="$BUNDLE_ROOT/Masterserver/deployment/realm-network-v3/verify_bundle.py"
[[ -f "$VERIFY" ]] || fail "bundle verifier is missing"
PYTHONDONTWRITEBYTECODE=1 python3 "$VERIFY" "$BUNDLE_ROOT" --expected-version "$EXPECTED_VERSION" || fail "bundle verification failed"
pass "archive contents, SHA-256 file inventory, and external-key policy verified"

[[ -r /etc/os-release ]] || fail "/etc/os-release is unavailable"
OS_ID="$(awk -F= '$1 == "ID" { gsub(/\"/, "", $2); print $2 }' /etc/os-release)"
[[ "$OS_ID" == "debian" || "$OS_ID" == "raspbian" ]] || fail "expected Raspberry Pi OS/Debian, found $OS_ID"
[[ -r /proc/device-tree/model ]] || fail "Raspberry Pi model information is unavailable"
MODEL="$(tr -d '\000' </proc/device-tree/model)"
[[ "$MODEL" == *"Raspberry Pi"* ]] || fail "hardware model is not a Raspberry Pi"
pass "OS and Raspberry Pi hardware identified"

ARCH="$(uname -m)"
[[ "$ARCH" == "aarch64" ]] || fail "expected aarch64, found $ARCH"
PYTHON_BIN=""
for candidate in /usr/bin/python3.12 /usr/bin/python3.13; do
    if [[ -x "$candidate" ]]; then
        PYTHON_BIN="$candidate"
        break
    fi
done
[[ -n "$PYTHON_BIN" ]] || fail "CPython 3.12 or 3.13 is required"
PYTHON_VERSION="$($PYTHON_BIN -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
case "$PYTHON_VERSION" in
    3.12)
        [[ -f "$BUNDLE_ROOT/Masterserver/requirements-pi.lock" ]] || fail "CPython 3.12 aarch64 lock is missing"
        ;;
    3.13)
        [[ -f "$BUNDLE_ROOT/Masterserver/requirements.lock" && -f "$BUNDLE_ROOT/Masterserver/requirements-pi313-uvloop.lock" ]] || fail "CPython 3.13 aarch64 locks are missing"
        ;;
    *)
        fail "unsupported Python version $PYTHON_VERSION"
        ;;
esac
pass "aarch64 and frozen CPython $PYTHON_VERSION dependency locks verified"

AVAILABLE_KIB="$(df -Pk /opt | awk 'NR == 2 { print $4 }')"
[[ "$AVAILABLE_KIB" =~ ^[0-9]+$ && "$AVAILABLE_KIB" -ge 1048576 ]] || fail "at least 1 GiB free under /opt is required"
MEM_KIB="$(awk '$1 == "MemTotal:" { print $2 }' /proc/meminfo)"
SWAP_KIB="$(awk '$1 == "SwapTotal:" { print $2 }' /proc/meminfo)"
[[ "$MEM_KIB" =~ ^[0-9]+$ && "$MEM_KIB" -ge 786432 ]] || fail "at least 768 MiB RAM is required"
[[ "$SWAP_KIB" =~ ^[0-9]+$ && "$SWAP_KIB" -ge 524288 ]] || fail "at least 512 MiB swap is required for the 1 GiB reference Pi"
pass "disk, RAM, and swap headroom verified"

[[ -d "$CURRENT_ROOT" && ! -L "$CURRENT_ROOT" ]] || fail "$CURRENT_ROOT must be the current real deployment directory"
[[ -x "$CURRENT_ROOT/.venv/bin/python" ]] || fail "current isolated Python runtime is missing"
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || fail "systemd environment file is missing or a symlink"
ENV_MODE="$(stat -c '%a' "$ENV_FILE")"
[[ "$ENV_MODE" =~ ^(600|640)$ ]] || fail "environment file mode must be 0600 or 0640"
[[ "$(env_value PARTICLE_REQUIRE_CONFIGURED_SIGNING_KEY)" == "true" ]] || fail "configured persistent signing key must be required"
KEY_FILE="$(env_value PARTICLE_SIGNING_KEY_FILE)"
KEY_FILE_REAL="$(readlink -f -- "$KEY_FILE")"
[[ "$KEY_FILE_REAL" == "$KEY_ROOT/"* && -f "$KEY_FILE_REAL" && ! -L "$KEY_FILE" ]] || fail "signing key must be a regular external file under $KEY_ROOT"
KEY_MODE="$(stat -c '%a' "$KEY_FILE_REAL")"
[[ "$KEY_MODE" =~ ^(600|640)$ ]] || fail "signing key mode must be 0600 or 0640"
METRICS_TOKEN="$(env_value PARTICLE_METRICS_TOKEN)"
[[ ${#METRICS_TOKEN} -ge 32 && "$METRICS_TOKEN" != *"replace"* ]] || fail "metrics token is missing, short, or still an example value"
CLOUDFLARE_TURN_ENABLED=false
if [[ "$TURN_MODE" == "disabled" ]]; then
    pass "explicit direct/STUN-only mode selected; TURN credentials and provider probes are not required"
elif [[ "$TURN_MODE" == "cloudflare" ]]; then
    [[ "$(awk -F= '$1 == "PARTICLE_CLOUDFLARE_TURN_KEY_ID" { count++ } END { print count + 0 }' "$ENV_FILE")" -le 1 ]] || fail "Cloudflare TURN key ID is duplicated"
    [[ "$(awk -F= '$1 == "PARTICLE_CLOUDFLARE_TURN_API_TOKEN" { count++ } END { print count + 0 }' "$ENV_FILE")" -le 1 ]] || fail "Cloudflare TURN API token is duplicated"
    CLOUDFLARE_TURN_KEY_ID="$(env_value PARTICLE_CLOUDFLARE_TURN_KEY_ID 2>/dev/null || true)"
    CLOUDFLARE_TURN_API_TOKEN="$(env_value PARTICLE_CLOUDFLARE_TURN_API_TOKEN 2>/dev/null || true)"
    CLOUDFLARE_TURN_TIMEOUT="$(env_value PARTICLE_CLOUDFLARE_TURN_TIMEOUT_SECONDS 2>/dev/null || printf '5.0')"
    TURN_TTL="$(env_value PARTICLE_TURN_TTL_SECONDS 2>/dev/null || printf '600')"
    [[ "$CLOUDFLARE_TURN_KEY_ID" =~ ^[A-Za-z0-9_-]{32}$ ]] || fail "Cloudflare TURN key ID has an invalid shape"
    [[ "$CLOUDFLARE_TURN_API_TOKEN" =~ ^[A-Za-z0-9_-]{64}$ ]] || fail "Cloudflare TURN API token has an invalid shape"
    [[ "$TURN_TTL" =~ ^[0-9]+$ && "$TURN_TTL" -ge 300 && "$TURN_TTL" -le 86400 ]] || fail "Cloudflare TURN credential TTL must be between 300 and 86400 seconds"
    PYTHONDONTWRITEBYTECODE=1 python3 -c 'import math,sys; value=float(sys.argv[1]); assert math.isfinite(value) and 0.1 <= value <= 15.0' "$CLOUDFLARE_TURN_TIMEOUT" >/dev/null 2>&1 || fail "Cloudflare TURN timeout must be between 0.1 and 15 seconds"
    CLOUDFLARE_TURN_ENABLED=true
else
    TURN_SECRET="$(env_value PARTICLE_TURN_SHARED_SECRET 2>/dev/null || true)"
    TURN_SECRETS="$(env_value PARTICLE_TURN_SHARED_SECRETS_JSON 2>/dev/null || true)"
    TURN_SERVERS="$(env_value PARTICLE_TURN_SERVERS_JSON 2>/dev/null || true)"
    CLOUDFLARE_TURN_KEY_ID="$(env_value PARTICLE_CLOUDFLARE_TURN_KEY_ID 2>/dev/null || true)"
    CLOUDFLARE_TURN_API_TOKEN="$(env_value PARTICLE_CLOUDFLARE_TURN_API_TOKEN 2>/dev/null || true)"
    [[ -z "$CLOUDFLARE_TURN_KEY_ID" && -z "$CLOUDFLARE_TURN_API_TOKEN" ]] || fail "legacy mode requires both Cloudflare TURN fields to be absent or empty"
    [[ ${#TURN_SECRET} -ge 16 || ( "$TURN_SECRETS" != "[]" && -n "$TURN_SECRETS" ) || ( "$TURN_SERVERS" != "[]" && -n "$TURN_SERVERS" ) ]] || fail "TURN credentials/providers are not configured"
fi
KEY_PIN="$(PYTHONDONTWRITEBYTECODE=1 $CURRENT_ROOT/.venv/bin/python - "$KEY_FILE_REAL" <<'PY'
import hashlib
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
key = serialization.load_pem_private_key(Path(sys.argv[1]).read_bytes(), password=None)
if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
    raise SystemExit("configured key is not P-256")
raw = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
print(hashlib.sha256(raw).hexdigest())
PY
)" || fail "persistent signing key could not be parsed as P-256"
[[ "$KEY_PIN" =~ ^[0-9a-f]{64}$ ]] || fail "persistent signing-key pin is invalid"
pass "external signing key and secret-bearing environment permissions verified"

if [[ "$CLOUDFLARE_TURN_ENABLED" == "true" ]]; then
    if ! PYTHONDONTWRITEBYTECODE=1 timeout --signal=TERM --kill-after=2s 12s python3 - "$ENV_FILE" <<'PY'
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MAX_RESPONSE_BYTES = 65_536
env_file = Path(sys.argv[1])
values = {}
for raw in env_file.read_text(encoding="utf-8").splitlines():
    stripped = raw.strip()
    if not stripped or stripped.startswith("#"):
        continue
    if "=" not in raw:
        raise SystemExit("Cloudflare TURN probe: FAIL: invalid environment syntax")
    key, value = raw.split("=", 1)
    if key in values:
        raise SystemExit("Cloudflare TURN probe: FAIL: duplicate environment key")
    values[key] = value

key_id = values.get("PARTICLE_CLOUDFLARE_TURN_KEY_ID", "")
token = values.get("PARTICLE_CLOUDFLARE_TURN_API_TOKEN", "")
if re.fullmatch(r"[A-Za-z0-9_-]{32}", key_id) is None or re.fullmatch(r"[A-Za-z0-9_-]{64}", token) is None:
    raise SystemExit("Cloudflare TURN probe: FAIL: configured credential pair is invalid")
try:
    configured_timeout = float(values.get("PARTICLE_CLOUDFLARE_TURN_TIMEOUT_SECONDS", "5.0"))
except ValueError:
    raise SystemExit("Cloudflare TURN probe: FAIL: configured timeout is invalid") from None
try:
    ttl = int(values.get("PARTICLE_TURN_TTL_SECONDS", "600"))
except ValueError:
    raise SystemExit("Cloudflare TURN probe: FAIL: configured TTL is invalid") from None
if not 300 <= ttl <= 86_400:
    raise SystemExit("Cloudflare TURN probe: FAIL: configured TTL is outside the safe range")
timeout = min(configured_timeout, 8.0)
request = urllib.request.Request(
    f"https://rtc.live.cloudflare.com/v1/turn/keys/{key_id}/credentials/generate-ice-servers",
    data=json.dumps({"ttl": ttl}, separators=(",", ":")).encode("ascii"),
    headers={
        "Accept": "application/json",
        "Accept-Encoding": "identity",
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    },
    method="POST",
)


class RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), RejectRedirects())
try:
    with opener.open(request, timeout=timeout) as response:  # fixed endpoint, no proxies or redirects
        if response.status != 201:
            raise SystemExit(f"Cloudflare TURN probe: FAIL: provider returned HTTP {response.status}")
        content_type = response.headers.get_content_type()
        content_encoding = response.headers.get("Content-Encoding")
        if content_type != "application/json" or content_encoding not in {None, "identity"}:
            raise SystemExit("Cloudflare TURN probe: FAIL: provider returned unsafe response metadata")
        raw = response.read(MAX_RESPONSE_BYTES + 1)
except urllib.error.HTTPError as exc:
    raise SystemExit(f"Cloudflare TURN probe: FAIL: provider returned HTTP {exc.code}") from None
except (OSError, TimeoutError, urllib.error.URLError):
    raise SystemExit("Cloudflare TURN probe: FAIL: provider request failed or timed out") from None
if len(raw) > MAX_RESPONSE_BYTES:
    raise SystemExit("Cloudflare TURN probe: FAIL: provider response exceeded 64 KiB")
try:
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    document = json.loads(raw, object_pairs_hook=reject_duplicates)
except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
    raise SystemExit("Cloudflare TURN probe: FAIL: provider returned invalid JSON") from None
servers = document.get("iceServers") if isinstance(document, dict) and set(document) == {"iceServers"} else None
if not isinstance(servers, list) or not 1 <= len(servers) <= 16:
    raise SystemExit("Cloudflare TURN probe: FAIL: provider returned an invalid ICE-server list")

allowed = {
    ("turn", "turn.cloudflare.com", 3478, "udp"),
    ("turn", "turn.cloudflare.com", 3478, "tcp"),
    ("turn", "turn.cloudflare.com", 80, "tcp"),
    ("turns", "turn.cloudflare.com", 5349, "tcp"),
    ("turns", "turn.cloudflare.com", 443, "tcp"),
}
observed = set()
url_count = 0
for server in servers:
    if not isinstance(server, dict):
        raise SystemExit("Cloudflare TURN probe: FAIL: provider returned an invalid ICE-server entry")
    username = server.get("username")
    credential = server.get("credential")
    urls = server.get("urls")
    entries = urls if isinstance(urls, list) else [urls]
    if not 1 <= len(entries) <= 16 or not all(isinstance(value, str) and 1 <= len(value) <= 256 for value in entries):
        raise SystemExit("Cloudflare TURN probe: FAIL: provider returned an invalid URL list")
    url_count += len(entries)
    if url_count > 32:
        raise SystemExit("Cloudflare TURN probe: FAIL: provider returned too many URLs")
    has_username = username is not None
    has_credential = credential is not None
    if not has_username and not has_credential:
        if set(server) != {"urls"} or set(entries) != {
            "stun:stun.cloudflare.com:3478",
            "stun:stun.cloudflare.com:53",
        }:
            raise SystemExit("Cloudflare TURN probe: FAIL: provider returned an invalid STUN entry")
        continue
    if (
        set(server) != {"urls", "username", "credential"}
        or not isinstance(username, str)
        or not isinstance(credential, str)
        or not 1 <= len(username) <= 512
        or not 1 <= len(credential) <= 512
        or not all(0x21 <= ord(character) <= 0x7E for character in username + credential)
    ):
        raise SystemExit("Cloudflare TURN probe: FAIL: provider returned malformed authenticated credentials")
    for value in entries:
        if not isinstance(value, str) or ":" not in value:
            raise SystemExit("Cloudflare TURN probe: FAIL: provider returned an invalid authenticated URL")
        scheme, remainder = value.split(":", 1)
        authority, _, query = remainder.partition("?")
        if "@" in authority or authority.count(":") != 1:
            raise SystemExit("Cloudflare TURN probe: FAIL: provider returned an unsafe authenticated URL")
        host, port_text = authority.rsplit(":", 1)
        parameters = urllib.parse.parse_qs(query, strict_parsing=True)
        transports = parameters.get("transport", [])
        if not port_text.isdigit() or set(parameters) != {"transport"} or len(transports) != 1:
            raise SystemExit("Cloudflare TURN probe: FAIL: provider returned an invalid authenticated URL")
        candidate = (scheme, host, int(port_text), transports[0])
        if candidate[2] == 53:
            continue
        if candidate not in allowed:
            raise SystemExit("Cloudflare TURN probe: FAIL: provider returned a URL outside the safe allowlist")
        observed.add(candidate)
if ("turn", "turn.cloudflare.com", 3478, "udp") not in observed or ("turns", "turn.cloudflare.com", 443, "tcp") not in observed:
    raise SystemExit("Cloudflare TURN probe: FAIL: required UDP 3478 or TLS 443 URL is absent")
print("Cloudflare TURN credential-generation probe: PASS")
PY
    then
        fail "Cloudflare TURN credential-generation probe failed"
    fi
    pass "managed Cloudflare TURN pair and outbound credential generation verified without displaying credentials"
fi

systemctl is-active --quiet particle-masterserver || fail "current particle-masterserver service is not active"
systemctl is-active --quiet cloudflared || fail "cloudflared service is not active"
if [[ "$TURN_MODE" == "disabled" ]]; then
    pass "direct/STUN-only mode requires no coturn service or managed TURN provider"
elif [[ "$CLOUDFLARE_TURN_ENABLED" == "true" ]]; then
    pass "managed Cloudflare TURN is authoritative; no active local coturn unit is required"
elif systemctl is-active --quiet coturn || systemctl is-active --quiet turnserver; then
    pass "local TURN service is active"
else
    pass "TURN is configured through an external provider; no local coturn unit is required"
fi
ss -ltn | grep -Eq '127\.0\.0\.1:8080|\[::1\]:8080' || fail "current loopback masterserver listener is absent"
curl --fail --silent --show-error --max-time 5 http://127.0.0.1:8080/healthz >/dev/null || fail "current /healthz failed"
curl --fail --silent --show-error --max-time 5 http://127.0.0.1:8080/readyz >/dev/null || fail "current /readyz failed"
STATUS="$(curl --fail --silent --show-error --max-time 5 http://127.0.0.1:8080/status)" || fail "current /status failed"
printf '%s' "$STATUS" | PYTHONDONTWRITEBYTECODE=1 "$CURRENT_ROOT/.venv/bin/python" -c 'import json,sys; value=json.load(sys.stdin); assert value["ready"] is True; assert "particle-discovery/1" in value["protocols"]; assert "particle-session/2" in value["protocols"]; assert value.get("v3Advertised", False) is False' || fail "current V1/V2 status contract is not ready or V3 was already activated"
pass "current V1/V2 service, selected connectivity mode, ports, health, and readiness verified"

printf '%s\n' "Preflight complete: PASS"
printf 'Signing-key pin (public): %s\n' "$KEY_PIN"
printf '%s\n' "No files, packages, services, firewall rules, or Pi state were modified."
