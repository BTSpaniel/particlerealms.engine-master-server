#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

# Recover the timestamped pre-cutover tree and force V3 advertisement dark.
set -Eeuo pipefail

BACKUP_ID=""
CURRENT="/opt/particle-masterserver"
BACKUP_ROOT="/var/backups/particle-masterserver"
ENV_FILE="/etc/particle-masterserver.env"
UNIT_FILE="/etc/systemd/system/particle-masterserver.service"
ROLLBACK_STARTED=0
BACKUP=""
RECOVERY=""

usage() { printf '%s\n' "Usage: sudo bash rollback.sh --backup-id YYYYMMDDTHHMMSSZ"; }
while (($#)); do
    case "$1" in
        --backup-id) BACKUP_ID="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ "$(id -u)" -eq 0 ]] || { printf '%s\n' 'Rollback: FAIL: run with sudo/root' >&2; exit 1; }
python3 "$CURRENT/deployment/realm-network-v3/storage_guard.py" --verify-role rollback || { printf '%s\n' 'Run rollback through storage_guard.py with an admitted peak allocation and duration' >&2; exit 1; }
[[ "$BACKUP_ID" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || { usage >&2; exit 2; }
BACKUP="$BACKUP_ROOT/$BACKUP_ID"
[[ "$BACKUP" == "$BACKUP_ROOT/"* && -d "$BACKUP/app" ]] || { printf '%s\n' 'Rollback: FAIL: validated backup app is missing' >&2; exit 1; }
[[ -f "$BACKUP/particle-masterserver.env" && -f "$BACKUP/particle-masterserver.service" ]] || { printf '%s\n' 'Rollback: FAIL: backup configuration is incomplete' >&2; exit 1; }
[[ -d "$CURRENT" && ! -L "$CURRENT" ]] || { printf '%s\n' 'Rollback: FAIL: current deployment is missing or a symlink' >&2; exit 1; }
[[ "$(stat -c '%d' "$CURRENT")" == "$(stat -c '%d' "$BACKUP")" ]] || { printf '%s\n' 'Rollback requires same-filesystem rename boundaries' >&2; exit 1; }

RECOVERY="$BACKUP_ROOT/rollback-forward-$BACKUP_ID-$(date -u +%Y%m%dT%H%M%SZ)"
[[ ! -e "$RECOVERY" ]] || { printf '%s\n' 'Rollback: FAIL: recovery timestamp collision' >&2; exit 1; }
install -d -o root -g particle -m 0750 "$RECOVERY"
HELPERS="$CURRENT/deployment/realm-network-v3"
python3 "$HELPERS/retention.py" mark --root "$BACKUP_ROOT" --candidate "$RECOVERY" --state pending
cp -a -- "$ENV_FILE" "$RECOVERY/particle-masterserver.env"
cp -a -- "$UNIT_FILE" "$RECOVERY/particle-masterserver.service"

restore_forward_on_error() {
    local status=$?
    trap - ERR
    set +e
    printf 'Rollback: FAIL (exit %s). Attempting forward recovery.\n' "$status" >&2
    if [[ "$ROLLBACK_STARTED" -eq 1 ]]; then
        systemctl stop particle-masterserver >/dev/null 2>&1
        if [[ -e "$CURRENT" && ! -e "$BACKUP/app" ]]; then mv -- "$CURRENT" "$BACKUP/app"; fi
        if [[ -d "$RECOVERY/forward-app" && ! -e "$CURRENT" ]]; then mv -- "$RECOVERY/forward-app" "$CURRENT"; fi
        install -o root -g root -m 0600 "$RECOVERY/particle-masterserver.env" "$ENV_FILE"
        install -o root -g root -m 0644 "$RECOVERY/particle-masterserver.service" "$UNIT_FILE"
        systemctl daemon-reload
        systemctl start particle-masterserver
        printf 'Forward recovery attempted; evidence preserved under %s.\n' "$RECOVERY" >&2
    fi
    exit "$status"
}
trap restore_forward_on_error ERR

systemctl stop particle-masterserver
# Never replace newer accepted ledger state or hide a migrated schema behind
# old code. A changed ledger requires reconciled recovery or a forward repair.
[[ -f "$BACKUP/ledger.json" ]] || { printf '%s\n' 'Rollback refused: ledger snapshot evidence is missing; service remains stopped' >&2; exit 1; }
python3 "$CURRENT/deployment/realm-network-v3/ledger_guard.py" assert-unchanged --environment "$ENV_FILE" --manifest "$BACKUP/ledger.json"
python3 "$CURRENT/deployment/realm-network-v3/ledger_guard.py" snapshot --environment "$ENV_FILE" --manifest "$RECOVERY/ledger.json"
ROLLBACK_STARTED=1
mv -- "$CURRENT" "$RECOVERY/forward-app"
mv -- "$BACKUP/app" "$CURRENT"
install -o root -g root -m 0600 "$BACKUP/particle-masterserver.env" "$ENV_FILE"
install -o root -g root -m 0644 "$BACKUP/particle-masterserver.service" "$UNIT_FILE"
"$RECOVERY/forward-app/.venv/bin/python" "$RECOVERY/forward-app/deployment/realm-network-v3/apply_env_delta.py" \
    --input "$ENV_FILE" --output "$RECOVERY/rollback.env" \
    --rollback-v3-dark
install -o root -g root -m 0600 "$RECOVERY/rollback.env" "$ENV_FILE"
systemctl daemon-reload
python3 "$RECOVERY/forward-app/deployment/realm-network-v3/storage_guard.py" --shrink-reservation 20000000
systemctl start particle-masterserver

"$RECOVERY/forward-app/.venv/bin/python" "$RECOVERY/forward-app/deployment/realm-network-v3/wait_ready.py" --timeout 210
STATUS="$(curl --fail --silent --show-error --max-time 5 http://127.0.0.1:8080/status)"
printf '%s' "$STATUS" | "$CURRENT/.venv/bin/python" -c 'import json,sys; value=json.load(sys.stdin); assert value["ready"] is True; assert value.get("v3Advertised", False) is False; assert "particle-session/2" in value["protocols"]'
V3_STATUS="$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time 5 http://127.0.0.1:8080/v3/manifest)"
[[ "$V3_STATUS" == "404" ]] || false

trap - ERR
python3 "$RECOVERY/forward-app/deployment/realm-network-v3/retention.py" mark --root "$BACKUP_ROOT" --candidate "$RECOVERY" --state rollback
python3 "$RECOVERY/forward-app/deployment/realm-network-v3/retention.py" prune --root "$BACKUP_ROOT" --candidate "$RECOVERY"
printf '%s\n' "Rollback complete: PASS"
printf 'Restored backup ID: %s\n' "$BACKUP_ID"
printf '%s\n' "PARTICLE_ADVERTISE_V3=false; V1/V2 ready; V3 manifest is dark (HTTP 404)."
printf 'Forward release preserved at: %s/forward-app\n' "$RECOVERY"
