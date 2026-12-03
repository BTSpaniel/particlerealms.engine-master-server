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
PROFILE="pi-aarch64"
MODE="upgrade"
RUNTIME_PYTHON=""
CURRENT_ROOT="/opt/particle-masterserver"
ENV_FILE="/etc/particle-masterserver.env"
KEY_ROOT="/etc/particle-masterserver"

usage() {
    printf '%s\n' "Usage: sudo bash preflight.sh [--bundle-root PATH] --version VERSION --turn-mode disabled|direct|auto|coturn|cloudflare|legacy [--profile pi-aarch64|ubuntu2404-x86_64] [--mode upgrade|install] [--runtime-python PATH]"
}

while (($#)); do
    case "$1" in
        --profile) PROFILE="$2"; shift 2 ;;
        --mode) MODE="$2"; shift 2 ;;
        --runtime-python) RUNTIME_PYTHON="$2"; shift 2 ;;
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
[[ "$TURN_MODE" =~ ^(disabled|direct|auto|coturn|cloudflare|legacy)$ ]] || { usage >&2; exit 2; }
[[ "$MODE" =~ ^(upgrade|install)$ && "$PROFILE" =~ ^(pi-aarch64|ubuntu2404-x86_64)$ ]] || { usage >&2; exit 2; }
[[ "$TURN_MODE" != direct ]] || TURN_MODE=disabled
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
ADMISSION_ROOT="${PARTICLE_RELEASE_ADMISSION_ROOT:-}"
ADMITTED_BUNDLE_ROOT="${PARTICLE_RELEASE_BUNDLE_ROOT:-}"
[[ "${PARTICLE_RELEASE_ARCHIVE_SHA256:-}" =~ ^[0-9a-f]{64}$ \
    && -n "$ADMISSION_ROOT" && ! -L "$ADMISSION_ROOT" && -d "$ADMISSION_ROOT" \
    && "$(stat -c '%u:%a' "$ADMISSION_ROOT")" == "0:2750" \
    && "$BUNDLE_ROOT" == "$ADMITTED_BUNDLE_ROOT" && "$BUNDLE_ROOT" == "$ADMISSION_ROOT/payload/"* ]] \
    || fail "use the preinstalled release admission control"
VERIFY="$BUNDLE_ROOT/Masterserver/deployment/realm-network-v3/verify_bundle.py"
[[ -f "$VERIFY" ]] || fail "bundle verifier is missing"
PYTHONDONTWRITEBYTECODE=1 python3 "$VERIFY" "$BUNDLE_ROOT" --expected-version "$EXPECTED_VERSION" || fail "bundle verification failed"
pass "archive contents, SHA-256 file inventory, and external-key policy verified"

[[ -r /etc/os-release ]] || fail "/etc/os-release is unavailable"
OS_ID="$(awk -F= '$1 == "ID" { gsub(/\"/, "", $2); print $2 }' /etc/os-release)"
if [[ "$PROFILE" == pi-aarch64 ]]; then
    [[ "$OS_ID" == "debian" || "$OS_ID" == "raspbian" ]] || fail "expected Raspberry Pi OS/Debian, found $OS_ID"
    [[ -r /proc/device-tree/model ]] || fail "Raspberry Pi model information is unavailable"
    MODEL="$(tr -d '\000' </proc/device-tree/model)"
    [[ "$MODEL" == *"Raspberry Pi"* ]] || fail "hardware model is not a Raspberry Pi"
fi

ARCH="$(uname -m)"
PYTHON_BIN=""
for candidate in /usr/bin/python3.12 /usr/bin/python3.13; do
    if [[ -x "$candidate" ]]; then
        PYTHON_BIN="$candidate"
        break
    fi
done
[[ -n "$PYTHON_BIN" ]] || fail "CPython 3.12 or 3.13 is required"
PYTHON_VERSION="$($PYTHON_BIN -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
source "$BUNDLE_ROOT/Masterserver/deployment/realm-network-v3/runtime_profile.sh"
particle_runtime_profile "$PROFILE" "$BUNDLE_ROOT/Masterserver" || fail "target runtime profile is unsupported"
pass "$PROFILE and frozen CPython $PYTHON_VERSION dependency locks verified"

AVAILABLE_KIB="$(df -Pk /opt | awk 'NR == 2 { print $4 }')"
[[ "$AVAILABLE_KIB" =~ ^[0-9]+$ && "$AVAILABLE_KIB" -ge 19531250 ]] || fail "at least 20 GB free under /opt is required"
MEM_KIB="$(awk '$1 == "MemTotal:" { print $2 }' /proc/meminfo)"
SWAP_KIB="$(awk '$1 == "SwapTotal:" { print $2 }' /proc/meminfo)"
[[ "$MEM_KIB" =~ ^[0-9]+$ && "$MEM_KIB" -ge 786432 ]] || fail "at least 768 MiB RAM is required"
if [[ "$PROFILE" == pi-aarch64 ]]; then
    [[ "$SWAP_KIB" =~ ^[0-9]+$ && "$SWAP_KIB" -ge 524288 ]] || fail "at least 512 MiB swap is required for the 1 GiB reference Pi"
else
    [[ "$MEM_KIB" -ge 3500000 ]] || fail "the VPS profile requires the 4 GB memory tier"
fi
pass "disk, RAM, and swap headroom verified"

if [[ "$MODE" == upgrade ]]; then
    [[ -d "$CURRENT_ROOT" && ! -L "$CURRENT_ROOT" ]] || fail "$CURRENT_ROOT must be the current real deployment directory"
else
    [[ ! -e "$CURRENT_ROOT" && ! -L "$CURRENT_ROOT" ]] || fail "fresh installation requires an absent current deployment"
    ! systemctl is-active --quiet particle-masterserver || fail "fresh installation must not replace an active service"
fi
RUNTIME_PYTHON="${RUNTIME_PYTHON:-$CURRENT_ROOT/.venv/bin/python}"
[[ -x "$RUNTIME_PYTHON" ]] || fail "isolated Python runtime is missing"
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || fail "systemd environment file is missing or a symlink"
ENV_MODE="$(stat -c '%a' "$ENV_FILE")"
[[ "$ENV_MODE" =~ ^(600|640)$ ]] || fail "environment file mode must be 0600 or 0640"
PYTHONDONTWRITEBYTECODE=1 "$RUNTIME_PYTHON" - "$BUNDLE_ROOT/Masterserver" "$ENV_FILE" "$TURN_MODE" <<'PY' || fail "candidate environment or storage policy is invalid"
import os
from pathlib import Path
import sys
root, environment, mode = sys.argv[1:]
sys.path.insert(0, str(Path(root) / "deployment/realm-network-v3"))
from apply_env_delta import _parse
from ledger_guard import configured_database
from storage_guard import load_policy, measure, free_space
configured_database(Path(environment))  # Reject quorum migration before staging or stopping a service.
values, _ = _parse(Path(environment).read_text(encoding="utf-8").splitlines(keepends=True))
values["PARTICLE_TURN_PROVIDER"] = {"legacy": "auto", "disabled": "direct"}.get(mode, mode)
if mode != "auto":
    values["PARTICLE_TURN_DISABLED"] = "true" if mode in {"direct", "disabled"} else "false"
os.environ.update(values)
sys.path.insert(0, root)
from app.config import Config
from app.turn import TurnCredentialIssuer
TurnCredentialIssuer(Config())  # Config validates its fields during construction.
roots, budget, reserve = load_policy(Path("/etc/particle-masterserver/storage-policy.json"))
used, _ = measure(roots)
if used > budget:
    raise ValueError("host allocation is already exceeded")
free_space(roots, reserve)
print("Candidate environment and registered storage inventory: PASS")
PY
[[ "$(env_value PARTICLE_REQUIRE_CONFIGURED_SIGNING_KEY)" == "true" ]] || fail "configured persistent signing key must be required"
KEY_FILE="$(env_value PARTICLE_SIGNING_KEY_FILE)"
KEY_FILE_REAL="$(readlink -f -- "$KEY_FILE")"
[[ "$KEY_FILE_REAL" == "$KEY_ROOT/"* && -f "$KEY_FILE_REAL" && ! -L "$KEY_FILE" ]] || fail "signing key must be a regular external file under $KEY_ROOT"
KEY_MODE="$(stat -c '%a' "$KEY_FILE_REAL")"
[[ "$KEY_MODE" =~ ^(600|640)$ ]] || fail "signing key mode must be 0600 or 0640"
runuser -u particle -- test -r "$KEY_FILE_REAL" || fail "the service account cannot read the configured signing key"
METRICS_TOKEN="$(env_value PARTICLE_METRICS_TOKEN)"
[[ ${#METRICS_TOKEN} -ge 32 && "$METRICS_TOKEN" != *"replace"* ]] || fail "metrics token is missing, short, or still an example value"
CLOUDFLARE_TURN_ENABLED=false
if [[ "$TURN_MODE" == auto ]]; then
    if [[ "$(env_value PARTICLE_TURN_DISABLED 2>/dev/null || true)" == true ]]; then
        TURN_MODE=disabled
    elif [[ -n "$(env_value PARTICLE_CLOUDFLARE_TURN_KEY_ID 2>/dev/null || true)" ]]; then
        TURN_MODE=cloudflare
    else
        TURN_MODE=legacy
    fi
fi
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
    [[ "$TURN_MODE" == coturn || ( -z "$CLOUDFLARE_TURN_KEY_ID" && -z "$CLOUDFLARE_TURN_API_TOKEN" ) ]] || fail "legacy mode requires both Cloudflare TURN fields to be absent or empty"
    [[ ${#TURN_SECRET} -ge 16 || ( "$TURN_SECRETS" != "[]" && -n "$TURN_SECRETS" ) || ( "$TURN_SERVERS" != "[]" && -n "$TURN_SERVERS" ) ]] || fail "TURN credentials/providers are not configured"
    if [[ "$TURN_MODE" == coturn ]]; then
        [[ ${#TURN_SECRET} -ge 16 || ( "$TURN_SECRETS" != "[]" && -n "$TURN_SECRETS" ) ]] || fail "coturn requires a shared secret"
        [[ "$(env_value PARTICLE_TURN_URLS_JSON)" != '[]' ]] || fail "coturn URLs are absent"
    fi
fi
KEY_PIN="$(PYTHONDONTWRITEBYTECODE=1 "$RUNTIME_PYTHON" - "$KEY_FILE_REAL" <<'PY'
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

# The settlement ledger is optional. When configured, its config and service key are external files like the
# node key, the key is its own, and the database lies in the service's state directory, its one writable path.
for SETTLEMENT_VARIABLE in PARTICLE_SETTLEMENT_CONFIG_FILE PARTICLE_SETTLEMENT_KEY_FILE; do
    [[ "$(awk -F= -v wanted="$SETTLEMENT_VARIABLE" '$1 == wanted { count++ } END { print count + 0 }' "$ENV_FILE")" -le 1 ]] || fail "$SETTLEMENT_VARIABLE is duplicated"
done
SETTLEMENT_CONFIG="$(env_value PARTICLE_SETTLEMENT_CONFIG_FILE 2>/dev/null || true)"
if [[ -n "$SETTLEMENT_CONFIG" ]]; then
    SETTLEMENT_KEY="$(env_value PARTICLE_SETTLEMENT_KEY_FILE 2>/dev/null || true)"
    [[ -n "$SETTLEMENT_KEY" ]] || fail "PARTICLE_SETTLEMENT_KEY_FILE is required with PARTICLE_SETTLEMENT_CONFIG_FILE"
    for SETTLEMENT_FILE in "$SETTLEMENT_CONFIG" "$SETTLEMENT_KEY"; do
        SETTLEMENT_FILE_REAL="$(readlink -f -- "$SETTLEMENT_FILE")"
        [[ "$SETTLEMENT_FILE_REAL" == "$KEY_ROOT/"* && -f "$SETTLEMENT_FILE_REAL" && ! -L "$SETTLEMENT_FILE" ]] || fail "settlement config and key must be regular external files under $KEY_ROOT"
        [[ "$(stat -c '%a' "$SETTLEMENT_FILE_REAL")" =~ ^(600|640)$ ]] || fail "settlement config and key modes must be 0600 or 0640"
    done
    [[ "$(readlink -f -- "$SETTLEMENT_KEY")" != "$KEY_FILE_REAL" ]] || fail "the settlement service key must not be the node signing key"
    PYTHONDONTWRITEBYTECODE=1 "$RUNTIME_PYTHON" - "$(readlink -f -- "$SETTLEMENT_CONFIG")" "$(readlink -f -- "$SETTLEMENT_KEY")" <<'PY' || fail "settlement config or service key is invalid"
import json
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
value = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if not isinstance(value, dict) or value.get("enabled") is not True:
    raise SystemExit("settlement config must be an enabled settlement object")
database = Path(str(value.get("databasePath", "")))
if not database.is_absolute() or database.parent != Path("/var/lib/particle-masterserver"):
    raise SystemExit("settlement databasePath must be a file directly under /var/lib/particle-masterserver")
key = serialization.load_pem_private_key(Path(sys.argv[2]).read_bytes(), password=None)
if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
    raise SystemExit("settlement service key is not P-256")
PY
    pass "settlement ledger configured: external config and P-256 service key; database in the state directory"
else
    pass "currency settlement ledger not configured; registered service-state retention still applies"
fi

if [[ "$CLOUDFLARE_TURN_ENABLED" == "true" ]]; then
    if ! timeout --signal=TERM --kill-after=2s 12s "$PYTHON_BIN" -IB - "$BUNDLE_ROOT/Masterserver" "$ENV_FILE" <<'PY'
import os
import pwd
import sys
import time
from pathlib import Path

root, environment = sys.argv[1:]
sys.path.insert(0, str(Path(root) / "deployment/realm-network-v3"))
from apply_env_delta import _parse
sys.path.insert(0, root)
from app.turn import CloudflareTurnHttpTransport, TurnUnavailableError, _parse_cloudflare_response

values, _ = _parse(Path(environment).read_text(encoding="utf-8").splitlines(keepends=True))
key_id = values["PARTICLE_CLOUDFLARE_TURN_KEY_ID"]
token = values["PARTICLE_CLOUDFLARE_TURN_API_TOKEN"]
ttl = int(values.get("PARTICLE_TURN_TTL_SECONDS", "600"))
timeout = min(float(values.get("PARTICLE_CLOUDFLARE_TURN_TIMEOUT_SECONDS", "5")), 8.0)
del values, _

# Read the protected configuration before dropping privileges for the outbound call.
account = pwd.getpwnam("particle")
if account.pw_uid == 0 or account.pw_gid == 0:
    raise SystemExit("Cloudflare TURN probe: FAIL: invalid service account")
os.setgroups([])
os.setgid(account.pw_gid)
os.setuid(account.pw_uid)

try:
    response = CloudflareTurnHttpTransport().generate(
        key_id=key_id, api_token=token, ttl_seconds=ttl, timeout_seconds=timeout,
    )
    if response.status != 201:
        raise SystemExit(f"Cloudflare TURN probe: FAIL: provider returned HTTP {response.status}")
    _parse_cloudflare_response(response, expires_at=int(time.time()) + ttl)
except TurnUnavailableError:
    raise SystemExit("Cloudflare TURN probe: FAIL: credential generation or validation failed") from None
print("Cloudflare TURN credential-generation probe: PASS")
PY
    then
        fail "Cloudflare TURN credential-generation probe failed"
    fi
    pass "managed Cloudflare TURN pair and outbound credential generation verified without displaying credentials"
fi

if [[ "$MODE" == upgrade ]]; then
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
printf '%s' "$STATUS" | PYTHONDONTWRITEBYTECODE=1 "$RUNTIME_PYTHON" -c 'import json,sys; value=json.load(sys.stdin); assert value["ready"] is True; assert "particle-discovery/1" in value["protocols"]; assert "particle-session/2" in value["protocols"]' || fail "current V1/V2 status contract is not ready"
pass "current V1/V2 service, selected connectivity mode, ports, health, and readiness verified"
fi

printf '%s\n' "Preflight complete: PASS"
printf 'Signing-key pin (public): %s\n' "$KEY_PIN"
printf '%s\n' "No files, packages, services, firewall rules, or Pi state were modified."
