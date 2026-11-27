#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

# Particle Masterserver - Installer (Linux/macOS)
# Creates an isolated virtual environment and installs the hash-locked runtime.
# Run this once (or again after requirements.txt changes). Use ./start.sh to run the server.
set -euo pipefail
cd "$(dirname "$0")"
PROFILE=auto
if [[ "${1:-}" == --profile && $# -eq 2 ]]; then
    PROFILE="$2"
elif [[ $# -ne 0 ]]; then
    printf '%s\n' 'Usage: install.sh [--profile auto|pi-aarch64|ubuntu2404-x86_64]' >&2
    exit 2
fi

echo
echo "======================================"
echo "Particle Masterserver - Installer"
echo "======================================"
echo

PYTHON_BIN="${PYTHON_BIN:-python3}"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    echo "Error: '$PYTHON_BIN' not found on PATH."
    echo "Install Python 3.11+ (e.g. 'sudo apt install python3') and try again,"
    echo "or set PYTHON_BIN=/path/to/python3 and re-run."
    exit 1
fi

echo "Creating isolated Python environment..."
source deployment/realm-network-v3/runtime_profile.sh
particle_runtime_profile "$PROFILE" "$PWD"
"$PYTHON_BIN" deployment/realm-network-v3/prepare_venv.py "$PWD/.venv"
"$PYTHON_BIN" -m venv --copies .venv
echo "Installing hash-verified dependencies..."
.venv/bin/python -m pip install --no-cache-dir --require-hashes --only-binary=:all: "${LOCK_ARGS[@]}"
.venv/bin/python -m pip check

echo
echo "======================================"
echo "Install complete."
echo "Run ./start.sh to launch the server."
echo "======================================"
echo
