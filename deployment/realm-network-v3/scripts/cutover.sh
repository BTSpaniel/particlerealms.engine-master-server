#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

# User-operated one-shot staged install and atomic same-filesystem cutover.
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
DEFAULT_BUNDLE_ROOT="$(readlink -f -- "$SCRIPT_DIR/../../../..")"
BUNDLE_ROOT="$DEFAULT_BUNDLE_ROOT"
VERSION=""
PUBLIC_V3_WS_URL=""
ADVERTISE_V3=""
ATLAS_ENABLED="false"
ATLAS_MESH_ENABLED="false"
TURN_MODE=""
PROFILE="pi-aarch64"
MODE="upgrade"
CURRENT="/opt/particle-masterserver"
TRUSTED_STORAGE_GUARD="/usr/local/lib/particle-masterserver/storage_guard.py"
BACKUP_ROOT="/var/backups/particle-masterserver"
ENV_FILE="/etc/particle-masterserver.env"
UNIT_FILE="/etc/systemd/system/particle-masterserver.service"
CLOUDFLARE_FILE="/etc/cloudflared/config.yml"
TURN_FILE="/etc/turnserver.conf"
CUTOVER_STARTED=0
SERVICE_STOPPED=0
BACKUP=""

usage() {
    printf '%s\n' "Usage: cutover.sh [--profile pi-aarch64|ubuntu2404-x86_64] [--mode upgrade|install] [--bundle-root PATH] --version VERSION --public-v3-ws-url wss://HOST/v3/ws --advertise-v3 true|false --turn-mode disabled|direct|auto|coturn|cloudflare|legacy [--atlas-enabled true|false] [--atlas-mesh-enabled true|false]"
}

while (($#)); do
    case "$1" in
        --profile) PROFILE="$2"; shift 2 ;;
        --mode) MODE="$2"; shift 2 ;;
        --bundle-root) BUNDLE_ROOT="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --public-v3-ws-url) PUBLIC_V3_WS_URL="$2"; shift 2 ;;
        --advertise-v3) ADVERTISE_V3="$2"; shift 2 ;;
        --atlas-enabled) ATLAS_ENABLED="$2"; shift 2 ;;
        --atlas-mesh-enabled) ATLAS_MESH_ENABLED="$2"; shift 2 ;;
        --turn-mode) TURN_MODE="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ "$(id -u)" -eq 0 ]] || { printf '%s\n' 'Cutover: FAIL: run with sudo/root' >&2; exit 1; }
[[ "$VERSION" =~ ^[0-9][A-Za-z0-9._-]{0,63}$ ]] || { usage >&2; exit 2; }
[[ "$ADVERTISE_V3" == "true" || "$ADVERTISE_V3" == "false" ]] || { usage >&2; exit 2; }
[[ "$ATLAS_ENABLED" == "true" || "$ATLAS_ENABLED" == "false" ]] || { usage >&2; exit 2; }
[[ "$ATLAS_MESH_ENABLED" == "true" || "$ATLAS_MESH_ENABLED" == "false" ]] || { usage >&2; exit 2; }
[[ "$TURN_MODE" =~ ^(disabled|direct|auto|coturn|cloudflare|legacy)$ ]] || { usage >&2; exit 2; }
[[ "$MODE" =~ ^(upgrade|install)$ && "$PROFILE" =~ ^(pi-aarch64|ubuntu2404-x86_64)$ ]] || { usage >&2; exit 2; }
[[ -n "$PUBLIC_V3_WS_URL" ]] || { usage >&2; exit 2; }
[[ "$ATLAS_ENABLED" != "true" || "$ADVERTISE_V3" == "true" ]] || { printf '%s\n' 'Cutover: FAIL: Atlas requires advertised V3' >&2; exit 1; }

BUNDLE_ROOT="$(readlink -f -- "$BUNDLE_ROOT")"
ADMISSION_ROOT="${PARTICLE_RELEASE_ADMISSION_ROOT:-}"
ADMITTED_BUNDLE_ROOT="${PARTICLE_RELEASE_BUNDLE_ROOT:-}"
[[ "${PARTICLE_RELEASE_ARCHIVE_SHA256:-}" =~ ^[0-9a-f]{64}$ \
    && -n "$ADMISSION_ROOT" && ! -L "$ADMISSION_ROOT" && -d "$ADMISSION_ROOT" \
    && "$(stat -c '%u:%a' "$ADMISSION_ROOT")" == "0:2750" \
    && "$BUNDLE_ROOT" == "$ADMITTED_BUNDLE_ROOT" && "$BUNDLE_ROOT" == "$ADMISSION_ROOT/payload/"* ]] \
    || { printf '%s\n' 'Cutover: FAIL: use the preinstalled release admission control' >&2; exit 1; }
SERVER_SOURCE="$BUNDLE_ROOT/Masterserver"
DEPLOY_ROOT="$SERVER_SOURCE/deployment/realm-network-v3"
STAGE="/opt/particle-masterserver-stage"
[[ "$STAGE" == /opt/particle-masterserver-stage && "$CURRENT" == "/opt/particle-masterserver" ]] || { printf '%s\n' 'Cutover: FAIL: deployment path invariant failed' >&2; exit 1; }
/usr/bin/python3 -I -B "$TRUSTED_STORAGE_GUARD" --verify-role deployment || { printf '%s\n' 'Run cutover through the preinstalled storage guard with an admitted peak allocation and duration' >&2; exit 1; }
[[ -d "$SERVER_SOURCE/app" ]] || { printf '%s\n' 'Cutover: FAIL: bundle server source is missing' >&2; exit 1; }
[[ ! -e "$STAGE" ]] || { printf 'Cutover: FAIL: stage already exists: %s\n' "$STAGE" >&2; exit 1; }

if [[ "$MODE" == upgrade ]]; then
    bash "$DEPLOY_ROOT/scripts/preflight.sh" --bundle-root "$BUNDLE_ROOT" --version "$VERSION" --turn-mode "$TURN_MODE" --profile "$PROFILE"
else
    [[ ! -e "$CURRENT" && ! -L "$CURRENT" ]] || { printf '%s\n' 'Fresh installation refuses an existing deployment' >&2; exit 1; }
    [[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || { printf '%s\n' 'Prepare the protected environment and external keys before fresh installation' >&2; exit 1; }
    id particle >/dev/null 2>&1 || { printf '%s\n' 'Prepare the particle service account before fresh installation' >&2; exit 1; }
    python3 "$DEPLOY_ROOT/verify_bundle.py" "$BUNDLE_ROOT" --expected-version "$VERSION"
fi

restore_on_error() {
    local status=$?
    trap - ERR
    set +e
    printf 'Cutover: FAIL (exit %s).\n' "$status" >&2
    if [[ "$CUTOVER_STARTED" -eq 1 && -n "$BACKUP" ]]; then
        systemctl stop particle-masterserver >/dev/null 2>&1
        if ! python3 "$DEPLOY_ROOT/ledger_guard.py" assert-unchanged --environment "$ENV_FILE" --manifest "$BACKUP/ledger.json"; then
            printf '%s\n' 'Automatic rollback refused: ledger changed. Service is stopped; preserve current ledger and repair forward.' >&2
            exit "$status"
        fi
    fi
    if [[ "$CUTOVER_STARTED" -eq 1 && -n "$BACKUP" && -d "$BACKUP/app" ]]; then
        systemctl stop particle-masterserver >/dev/null 2>&1
        if [[ -e "$CURRENT" && ! -e "$BACKUP/failed-app" ]]; then
            mv -- "$CURRENT" "$BACKUP/failed-app"
        fi
        if [[ ! -e "$CURRENT" ]]; then
            mv -- "$BACKUP/app" "$CURRENT"
        fi
        if [[ -f "$BACKUP/particle-masterserver.env" ]]; then
            install -o root -g root -m 0600 "$BACKUP/particle-masterserver.env" "$ENV_FILE"
        fi
        if [[ -f "$BACKUP/particle-masterserver.service" ]]; then
            install -o root -g root -m 0644 "$BACKUP/particle-masterserver.service" "$UNIT_FILE"
        fi
        systemctl daemon-reload
        systemctl start particle-masterserver
        printf 'Automatic rollback: attempted. Preserved failed release under %s/failed-app.\n' "$BACKUP" >&2
    elif [[ "$CUTOVER_STARTED" -eq 1 && "$MODE" == install && -d "$CURRENT" ]]; then
        mv -- "$CURRENT" "$BACKUP/failed-app"
        install -o root -g root -m 0600 "$BACKUP/particle-masterserver.env" "$ENV_FILE"
        printf '%s\n' 'Fresh installation failed; service remains stopped and failed source is preserved.' >&2
    elif [[ -n "$BACKUP" && -d "$BACKUP" && -d "$STAGE" && ! -e "$BACKUP/aborted-stage" ]]; then
        mv -- "$STAGE" "$BACKUP/aborted-stage"
        printf 'No live swap occurred. The staged tree was preserved under %s/aborted-stage.\n' "$BACKUP" >&2
    else
        printf 'No live swap occurred. The current service was not changed. Stage/backup evidence was preserved.\n' >&2
    fi
    if [[ "$CUTOVER_STARTED" -eq 0 && "$SERVICE_STOPPED" -eq 1 && "$MODE" == upgrade ]]; then
        systemctl start particle-masterserver
    fi
    if [[ -n "$BACKUP" && -f "$BACKUP/.particle-disposable.json" ]]; then
        python3 "$DEPLOY_ROOT/retention.py" mark --root "$BACKUP_ROOT" --candidate "$BACKUP" --state failure
        python3 "$DEPLOY_ROOT/retention.py" prune --root "$BACKUP_ROOT" --candidate "$BACKUP" || printf '%s\n' 'Retention refused cleanup; retained paths require inspection before another deployment.' >&2
    fi
    exit "$status"
}
trap restore_on_error ERR

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP="$BACKUP_ROOT/$TIMESTAMP"
[[ ! -e "$BACKUP" ]] || { printf '%s\n' 'Cutover: FAIL: backup timestamp collision' >&2; exit 1; }
install -d -o root -g particle -m 0750 "$BACKUP_ROOT" "$BACKUP"
[[ "$(stat -c '%d' /opt)" == "$(stat -c '%d' "$BACKUP_ROOT")" ]] || { printf '%s\n' 'Cutover requires runtime, stage and rollback directories on the same filesystem' >&2; exit 1; }
python3 "$DEPLOY_ROOT/retention.py" mark --root "$BACKUP_ROOT" --candidate "$BACKUP" --state pending
install -d -o particle -g particle -m 0750 "$STAGE"
cp -a -- "$SERVER_SOURCE/." "$STAGE/"
chown -R particle:particle "$STAGE"
find "$STAGE" -type f -name '*.sh' -exec chmod 0755 {} +

PYTHON_BIN=""
for candidate in /usr/bin/python3.12 /usr/bin/python3.13; do
    if [[ -x "$candidate" ]]; then PYTHON_BIN="$candidate"; break; fi
done
[[ -n "$PYTHON_BIN" ]] || false
PYTHON_VERSION="$($PYTHON_BIN -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
if [[ "$PROFILE" == ubuntu2404-x86_64 ]]; then
    # pip may reuse already-installed versions without verifying their wheel hashes.
    runuser -u particle -- "$PYTHON_BIN" -I -B "$STAGE/deployment/realm-network-v3/prepare_venv.py" --require-fresh "$STAGE/.venv"
fi
runuser -u particle -- env PYTHON_BIN="$PYTHON_BIN" PYTHONDONTWRITEBYTECODE=1 bash "$STAGE/install.sh" --profile "$PROFILE"
runuser -u particle -- env PYTHONPATH="$STAGE" "$STAGE/.venv/bin/python" -c 'from app.main import create_app; assert create_app() is not None'
if [[ "$MODE" == install ]]; then
    bash "$DEPLOY_ROOT/scripts/preflight.sh" --bundle-root "$BUNDLE_ROOT" --version "$VERSION" --turn-mode "$TURN_MODE" --profile "$PROFILE" --mode install --runtime-python "$STAGE/.venv/bin/python"
fi

cp -a -- "$ENV_FILE" "$BACKUP/particle-masterserver.env"
[[ ! -f "$UNIT_FILE" ]] || cp -a -- "$UNIT_FILE" "$BACKUP/particle-masterserver.service"
[[ ! -f "$CLOUDFLARE_FILE" ]] || cp -a -- "$CLOUDFLARE_FILE" "$BACKUP/cloudflared-config.yml"
[[ ! -f "$TURN_FILE" ]] || cp -a -- "$TURN_FILE" "$BACKUP/turnserver.conf"
"$STAGE/.venv/bin/python" "$STAGE/deployment/realm-network-v3/apply_env_delta.py" \
    --input "$ENV_FILE" --output "$BACKUP/particle-masterserver.env.next" \
    --public-v3-ws-url "$PUBLIC_V3_WS_URL" --advertise-v3 "$ADVERTISE_V3" \
    --atlas-enabled "$ATLAS_ENABLED" --atlas-mesh-enabled "$ATLAS_MESH_ENABLED" \
    --turn-mode "$TURN_MODE"
chmod 0600 "$BACKUP/particle-masterserver.env.next"
printf 'BACKUP_ID=%s\nRELEASE_VERSION=%s\nCREATED_AT=%s\n' "$TIMESTAMP" "$VERSION" "$TIMESTAMP" >"$BACKUP/metadata.env"
chmod 0600 "$BACKUP/metadata.env"

if [[ "$MODE" == upgrade ]]; then systemctl stop particle-masterserver; SERVICE_STOPPED=1; fi
python3 "$DEPLOY_ROOT/ledger_guard.py" snapshot --environment "$ENV_FILE" --manifest "$BACKUP/ledger.json"
CUTOVER_STARTED=1
if [[ "$MODE" == upgrade ]]; then mv -- "$CURRENT" "$BACKUP/app"; fi
mv -- "$STAGE" "$CURRENT"
install -o root -g root -m 0600 "$BACKUP/particle-masterserver.env.next" "$ENV_FILE"
install -o root -g root -m 0644 "$CURRENT/systemd/particle-masterserver.service" "$UNIT_FILE"
install -d -o root -g root -m 0755 /etc/systemd/journald@particle-masterserver.conf.d
install -o root -g root -m 0644 "$CURRENT/systemd/journald@particle-masterserver.conf.d/storage.conf" /etc/systemd/journald@particle-masterserver.conf.d/storage.conf
systemctl daemon-reload
/usr/bin/python3 -I -B "$TRUSTED_STORAGE_GUARD" --shrink-reservation 20000000
systemctl start particle-masterserver

"$CURRENT/.venv/bin/python" "$CURRENT/deployment/realm-network-v3/wait_ready.py" --timeout 210
"$CURRENT/.venv/bin/python" "$CURRENT/deployment/realm-network-v3/scripts/post_deploy_smoke.py" \
    --bundle-root "$BUNDLE_ROOT" --expect-v3 "$ADVERTISE_V3" --expect-atlas "$ATLAS_ENABLED" \
    --expect-turn-mode "$TURN_MODE" \
    --receipt "$BACKUP/post-cutover-smoke.json"

trap - ERR
python3 "$DEPLOY_ROOT/retention.py" mark --root "$BACKUP_ROOT" --candidate "$BACKUP" --state rollback
python3 "$DEPLOY_ROOT/retention.py" prune --root "$BACKUP_ROOT" --candidate "$BACKUP"
printf '%s\n' "Cutover complete: PASS"
printf 'Release version: %s\n' "$VERSION"
printf 'Backup ID: %s\n' "$TIMESTAMP"
printf '%s\n' "V1/V2 remained active; V3 advertisement is $ADVERTISE_V3; Atlas is $ATLAS_ENABLED."
printf 'Connectivity mode: %s\n' "$TURN_MODE"
printf 'Rollback candidate: %s (invoke rollback.sh through storage_guard.py with --log-name rollback)\n' "$TIMESTAMP"
