#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

# Shared target selection for installation and deployment; no packages installed.
particle_runtime_profile() {
    local profile="$1" source_root="$2" os_id os_version architecture identity implementation version
    architecture="$(uname -m)"
    identity="$("$PYTHON_BIN" -I -B -c 'import sys; print(f"{sys.implementation.name}:{sys.version_info.major}.{sys.version_info.minor}")')" || return 1
    implementation="${identity%%:*}"
    version="${identity#*:}"
    LOCK_ARGS=(-r "$source_root/requirements.lock")
    if [[ "$profile" == "auto" ]]; then
        if [[ "$(uname -s)" == Linux && "$architecture" == x86_64 ]]; then
            profile=ubuntu2404-x86_64
        elif [[ "$architecture" == aarch64 ]]; then
            profile=pi-aarch64
        fi
    fi
    case "$profile" in
        ubuntu2404-x86_64)
            os_id="$(awk -F= '$1 == "ID" { gsub(/\"/, "", $2); print $2 }' /etc/os-release)"
            os_version="$(awk -F= '$1 == "VERSION_ID" { gsub(/\"/, "", $2); print $2 }' /etc/os-release)"
            [[ "$os_id" == ubuntu && "$os_version" == 24.04 && "$architecture" == x86_64 && "$implementation" == cpython && "$version" == 3.12 ]] || {
                printf '%s\n' 'Runtime: Ubuntu 24.04 x86_64 with CPython 3.12 is required' >&2; return 1;
            }
            LOCK_ARGS=(-r "$source_root/requirements-ubuntu2404-x86_64.lock")
            ;;
        pi-aarch64)
            [[ "$architecture" == aarch64 ]] || { printf '%s\n' 'Runtime: Pi profile requires aarch64' >&2; return 1; }
            [[ "$implementation" == cpython ]] || { printf '%s\n' 'Runtime: Pi supports CPython 3.12 or 3.13' >&2; return 1; }
            case "$version" in
                3.12) LOCK_ARGS=(-r "$source_root/requirements-pi.lock") ;;
                3.13) LOCK_ARGS=(-r "$source_root/requirements.lock" -r "$source_root/requirements-pi313-uvloop.lock") ;;
                *) printf '%s\n' 'Runtime: Pi supports CPython 3.12 or 3.13' >&2; return 1 ;;
            esac
            ;;
        auto) ;;
        *) printf '%s\n' 'Runtime: unknown target profile' >&2; return 1 ;;
    esac
    local argument
    for argument in "${LOCK_ARGS[@]}"; do
        [[ "$argument" == -r || ( -f "$argument" && ! -L "$argument" ) ]] || {
            printf 'Runtime: required lock is missing or linked: %s\n' "$argument" >&2; return 1;
        }
    done
}
