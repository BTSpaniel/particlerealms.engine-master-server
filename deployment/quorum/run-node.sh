#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
set -euo pipefail
: "${PARTICLE_QUORUM_NODE_CONFIG_FILE:?Set the absolute approved quorum node configuration path}"
: "${PARTICLE_STORAGE_POLICY_FILE:?Set the shared host storage policy path}"
: "${PARTICLE_QUORUM_GROWTH_BYTES:?Set a positive shared storage reservation for this node}"
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
python_bin="${PARTICLE_PYTHON_BIN:-python3}"
cd -- "$project_root"
# storage_guard accounts for all declared roots and stops this process group,
# including the Comet child, at its aggregate limit. Nothing is auto-pruned.
exec "$python_bin" -B "$project_root/deployment/realm-network-v3/storage_guard.py" \
  --policy "$PARTICLE_STORAGE_POLICY_FILE" --planned-bytes "$PARTICLE_QUORUM_GROWTH_BYTES" --log-name quorum -- \
  "$python_bin" -B -m settlement.quorum_node --config "$PARTICLE_QUORUM_NODE_CONFIG_FILE"
