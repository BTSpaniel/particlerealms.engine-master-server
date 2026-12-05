# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Shared, deterministic release-file accounting for the V3 Pi handoff."""

from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path


HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
VERSION_PATTERN = re.compile(r"[0-9][A-Za-z0-9._-]{0,63}\Z")
TEST_RECEIPT_FORMAT = "realm-network-v3-test-receipt/2"
RELEASE_MANIFEST_FORMAT = "realm-network-v3-release/2"
ARCHIVE_MANIFEST_FORMAT = "realm-network-v3-archive-manifest/2"
NO_TURN_BROWSER_GATE_NAME = "explicit-no-turn-browser-gate"
NO_TURN_BROWSER_PASS_LINE = (
    "tests/network/no-turn-browser-test.html: PASSED 15 checks passed"
)
EMBEDDED_RUNTIME_BROWSER_GATE_NAME = "embedded-v3-browser-runtime"
EMBEDDED_RUNTIME_BROWSER_PASS_LINE = (
    "tests/network/particle-network-v3-runtime-test.html: PASSED 30 checks passed"
)
ENDPOINT_R7_BROWSER_GATE_NAME = "embedded-r7-endpoint-runtime"
ENDPOINT_R7_BROWSER_PASS_LINE = (
    "tests/network/particle-endpoint-r7-runtime-test.html: PASSED 11 R7 endpoint checks passed"
)
REQUIRED_RECEIPT_COMMANDS = frozenset({
    "masterserver-pytest",
    "mesh-evidence-pytest",
    "live-v3-browser-gate",
    EMBEDDED_RUNTIME_BROWSER_GATE_NAME,
    ENDPOINT_R7_BROWSER_GATE_NAME,
    NO_TURN_BROWSER_GATE_NAME,
    "post-cutover-local-smoke",
    "local-v3-128-gate",
})
INCLUDED_ROOT_FILES = (
    "LICENSE",
    "NOTICE.md",
    "README.md",
    "PI5_SETUP.md",
    "REALM_NETWORK_V3_DELTA.md",
    "TRUST_AND_ROTATION.md",
    "generate_signing_key.py",
    "install.sh",
    "start.sh",
    "particle-masterserver.env.example",
    "requirements.txt",
    "requirements.lock",
    "requirements-pi.lock",
    "requirements-pi313-uvloop.lock",
    "requirements-ubuntu2404-x86_64.lock",
)
INCLUDED_TREES = (
    "app",
    "cloudflared",
    "coturn",
    "deployment/realm-network-v3",
    "deployment/quorum",
    "nginx",
    "settlement",
    "streams",
    "systemd",
    "tests",
)
INCLUDED_NETWORK_TOOLS = (
    "mesh_test.py",
    "run_local_v3_128_gate.py",
    "validate_mesh_evidence.py",
)
INCLUDED_VALIDATION_TOOLS = (
    "tools/testing_platform/__init__.py",
    "tools/testing_platform/execution.py",
    "tools/tooling/__init__.py",
    "tools/tooling/provenance.py",
)
CLIENT_SOURCE_EVIDENCE_PATHS = (
    "agi/network/TrainingStateChannel.js",
    "engine/network/index.js",
    "engine/network/routes/index.js",
    "engine/network/routes/RouteSessionManager.js",
    "engine/network/routes/RouteProtocolRegistry.js",
    "engine/network/routes/OsNetworkSession.js",
    "engine/network/endpoint/ParticleEndpointRuntime.js",
    "engine/network/endpoint/index.js",
    "engine/network/realm/health/ReachabilityProjection.js",
    "engine/network/realm/health/index.js",
    "engine/network/stateChannels/MeshStateChannelTransport.js",
    "engine/network/stateChannels/SseStateChannelTransport.js",
    "engine/network/stateChannels/StateChannelFederationProof.js",
    "engine/network/stateChannels/StateChannelTransportResolver.js",
    "engine/network/stateChannels/StateChannelAuthorityCoordinator.js",
    "engine/network/daemon/ParticleNetworkDaemon.js",
    "engine/network/daemon/ParticleNetworkPreferredDaemon.js",
    "engine/network/realm/currency/CurrencyContracts.js",
    "engine/network/realm/currency/CurrencyNetworks.js",
    "engine/network/realm/currency/CometBftFinality.js",
    "engine/network/realm/currency/QuorumWire.js",
    "engine/network/realm/currency/SupplyReport.js",
    "engine/contribution/BlastContributionAdapter.js",
    "engine/contribution/BlastContributionWorker.js",
    "engine/network/chunks/ChunkTransport.js",
    "engine/network/chunks/ChunkCache.js",
    "engine/network/chunks/SwarmFetchCoordinator.js",
    "engine/network/chunks/Manifest.js",
    "engine/network/chunks/index.js",
    "engine/network/carrier/CarrierIdentity.js",
    "engine/network/carrier/CarrierPacket.js",
    "engine/network/carrier/CarrierRelay.js",
    "engine/network/dht/DhtMessages.js",
    "engine/network/dht/DhtTransport.js",
    "engine/network/routes/MasterServerList.js",
    "engine/collab/CollabCore.js",
    "engine/collab/CollabSignal.js",
    "tests/network/collab-particle-discovery.test.mjs",
    "tests/network/no-turn-browser-test.html",
    "tests/network/particle-network-v3-runtime-test.html",
    "tests/network/particle-network-v3-runtime-test.js",
    "tests/network/particle-endpoint-r7-runtime-test.html",
    "tests/network/particle-endpoint-r7-runtime-test.js",
    "tests/network/realm/realm-syscall-contracts.test.js",
    "tests/network/full-os-smoke-sources.json",
    "tests/network/full-os-smoke.js",
    "tests/network/os-app-smoke.js",
    "tests/network/securemesh-cache-lifecycle.test.mjs",
    "tests/network/run_realm_browser_tests.py",
    "tests/network/run_local_v3_browser_gate.py",
    "tests/state-channel-sse-recovery-test.html",
    "tests/state-channel-sse-recovery-test.js",
    "tests/state-channel-federation-proof-test.js",
    "tests/resource-contribution.html",
    "tests/resource-contribution.test.js",
    "tests/network/realm/currency-contracts.test.html",
    "tests/network/realm/currency-contracts.test.js",
    "tests/kernel/currency-service.html",
    "tests/kernel/currency-service.test.js",
    "tests/kernel/currency-cross-ledger.html",
    "tests/kernel/currency-cross-ledger.test.js",
    "tests/kernel/currency-networks.html",
    "tests/kernel/currency-networks.test.js",
    "tests/kernel/currency-test-console.js",
    "tests/kernel/cometbft-finality.html",
    "tests/kernel/cometbft-finality.test.js",
    "webgpu-os/drivers/EmbeddedParticleNode.js",
    "webgpu-os/drivers/NetworkDriver.js",
    "webgpu-os/drivers/RealmNetworkFeatureFlags.js",
    "webgpu-os/kernel/Syscalls.js",
    "webgpu-os/kernel/CurrencyService.js",
    "webgpu-os/kernel/ContributionService.js",
    "webgpu-os/kernel/ResourceContributionController.js",
    "webgpu-os/kernel/CurrencyRecoveryStore.js",
    "webgpu-os/kernel/CurrencyCrossLedger.js",
    "webgpu-os/factory/apps/chatroom/index.js",
    "webgpu-os/factory/apps/chatroom/social/KeyAgreement.js",
    "webgpu-os/factory/apps/wallet/WalletApp.js",
    "webgpu-os/factory/apps/wallet/CrossLedgerPanel.js",
    "webgpu-os/factory/apps/network-manager/NetworkManagerApp.js",
)
IGNORED_PARTS = {"__pycache__", ".pytest_cache", ".venv", "dist"}
# A settlement ledger and its WAL never enter an archive; they live under the service's state directory.
FORBIDDEN_SUFFIXES = {".key", ".p12", ".pfx", ".jks", ".db", ".sqlite", ".sqlite3", ".sqlite3-wal", ".sqlite3-shm"}
FORBIDDEN_NAMES = {
    ".env",
    "node-signing-key.pem",
    "node-mesh-client-key.pem",
    "evidence-witness.pem",
    "settlement-signing-key.pem",
    "settlement.json",
}
PRIVATE_KEY_MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN OPENSSH PRIVATE KEY-----",
)
CLOUDFLARE_TURN_TOKEN_PLACEHOLDER = b"replace-with-64-character-turn-key-api-token"
LITERAL_BEARER_TOKEN = re.compile(
    rb"Authorization\s*:\s*Bearer\s+([A-Za-z0-9_-]{64})(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)


def contains_private_key(value: bytes) -> bool:
    return any(line.strip() in PRIVATE_KEY_MARKERS for line in value.splitlines())


def contains_cloudflare_turn_secret(value: bytes) -> bool:
    variable = b"PARTICLE_CLOUDFLARE_TURN_API_TOKEN"
    for line in value.splitlines():
        left, separator, right = line.partition(b"=")
        if not separator or left.strip() != variable:
            continue
        candidate = right.strip()
        if candidate[:1] in {b'"', b"'"}:
            quote = candidate[:1]
            end = candidate.find(quote, 1)
            if end < 0 or (candidate[end + 1 :].strip() and not candidate[end + 1 :].strip().startswith(b"#")):
                return True
            candidate = candidate[1:end]
        else:
            candidate = candidate.split(b"#", 1)[0].strip()
        if candidate not in {b"", CLOUDFLARE_TURN_TOKEN_PLACEHOLDER}:
            return True
    return LITERAL_BEARER_TOKEN.search(value) is not None


def validate_version(value: str) -> str:
    if not VERSION_PATTERN.fullmatch(value):
        raise ValueError("version must match [0-9][A-Za-z0-9._-]{0,63}")
    return value


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _eligible(path: Path) -> bool:
    relative = path.relative_to(REPO_ROOT)
    if any(part in IGNORED_PARTS for part in relative.parts):
        return False
    if path.is_symlink():
        raise ValueError(f"release input may not be a symlink: {relative.as_posix()}")
    if not path.is_file():
        return False
    lowered = path.name.lower()
    if lowered in FORBIDDEN_NAMES or path.suffix.lower() in FORBIDDEN_SUFFIXES:
        raise ValueError(f"forbidden secret-bearing filename: {relative.as_posix()}")
    data = path.read_bytes()
    if contains_private_key(data):
        raise ValueError(f"private key material found in release input: {relative.as_posix()}")
    if contains_cloudflare_turn_secret(data):
        raise ValueError(f"Cloudflare TURN API token material found in release input: {relative.as_posix()}")
    return True


def release_files() -> tuple[Path, ...]:
    masterserver = REPO_ROOT / "Masterserver"
    selected: set[Path] = set()
    for name in INCLUDED_ROOT_FILES:
        path = masterserver / name
        if not path.is_file():
            raise FileNotFoundError(f"required release file is missing: {path}")
        selected.add(path)
    for name in INCLUDED_TREES:
        root = masterserver / name
        if not root.is_dir():
            raise FileNotFoundError(f"required release directory is missing: {root}")
        selected.update(path for path in root.rglob("*") if _eligible(path))
    network_root = REPO_ROOT / "tests" / "network"
    for name in INCLUDED_NETWORK_TOOLS:
        path = network_root / name
        if not path.is_file():
            raise FileNotFoundError(f"required release test tool is missing: {path}")
        selected.add(path)
    for name in INCLUDED_VALIDATION_TOOLS:
        path = REPO_ROOT / name
        if not path.is_file():
            raise FileNotFoundError(f"required validation process-owner source is missing: {path}")
        selected.add(path)
    result = tuple(sorted((path for path in selected if _eligible(path)), key=archive_relative_path))
    if not result:
        raise RuntimeError("release file set is empty")
    return result


def client_source_evidence_files() -> tuple[Path, ...]:
    """Return client files hashed into release evidence but excluded from the Pi archive."""
    selected: list[Path] = []
    for relative in CLIENT_SOURCE_EVIDENCE_PATHS:
        path = REPO_ROOT / relative
        if not path.is_file():
            raise FileNotFoundError(f"required client evidence file is missing: {path}")
        if not _eligible(path):
            raise ValueError(f"client evidence file is ineligible: {relative}")
        selected.append(path)
    return tuple(selected)


def archive_relative_path(path: Path) -> str:
    return path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()


def file_records(files: tuple[Path, ...] | list[Path]) -> list[dict[str, int | str]]:
    return [
        {
            "path": archive_relative_path(path),
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }
        for path in files
    ]


def source_digest(records: list[dict[str, int | str]]) -> str:
    ordered = sorted(records, key=lambda item: str(item["path"]))
    normalized = json.dumps(ordered, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_bytes(normalized.encode("utf-8"))


def validate_client_source_records(
    records: object,
) -> list[dict[str, int | str]]:
    if not isinstance(records, list) or not records:
        raise ValueError("client source evidence is empty or invalid")
    expected_paths = set(CLIENT_SOURCE_EVIDENCE_PATHS)
    observed_paths: set[str] = set()
    for record in records:
        if not isinstance(record, dict) or set(record) != {"path", "bytes", "sha256"}:
            raise ValueError("client source evidence contains an invalid record")
        relative = record["path"]
        byte_count = record["bytes"]
        digest = record["sha256"]
        if not isinstance(relative, str) or relative not in expected_paths or relative in observed_paths:
            raise ValueError("client source evidence paths are invalid or duplicated")
        if isinstance(byte_count, bool) or not isinstance(byte_count, int) or byte_count < 0:
            raise ValueError("client source evidence byte count is invalid")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise ValueError("client source evidence digest is invalid")
        observed_paths.add(relative)
    if observed_paths != expected_paths:
        raise ValueError("client source evidence does not cover the frozen client contract")
    return records


def release_source_inventory() -> tuple[list[dict[str, int | str]], str]:
    records = file_records(list(release_files()))
    return records, source_digest(records)


def client_source_evidence() -> tuple[list[dict[str, int | str]], str]:
    records = file_records(list(client_source_evidence_files()))
    return records, source_digest(records)


def current_source_inventory() -> tuple[list[dict[str, int | str]], str]:
    release_records, _ = release_source_inventory()
    client_records, _ = client_source_evidence()
    records = release_records + client_records
    return records, source_digest(records)


def read_release_object(path: Path, label: str) -> dict:
    """Read an unambiguous release document without external dependencies."""
    def unique_object(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("duplicate JSON property")
        return value

    def reject_constant(_token):
        raise ValueError("non-finite JSON literal")

    def finite_float(token):
        value = float(token)
        if not math.isfinite(value):
            reject_constant(token)
        return value

    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object,
                           parse_constant=reject_constant, parse_float=finite_float)
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"{label} is unreadable: {exc}") from exc
    if type(value) is not dict:
        raise ValueError(f"{label} must be a JSON object")
    return value


def validate_test_receipt(
    value: object,
    *,
    expected_source_digest: str,
    expected_client_records: list[dict[str, int | str]],
) -> dict:
    """Validate a passing receipt against the exact server and client source evidence."""
    if not isinstance(value, dict):
        raise ValueError("test receipt must be a JSON object")
    expected_client_records = validate_client_source_records(expected_client_records)
    commands = value.get("commands")
    if not isinstance(commands, list) or not commands or not all(isinstance(item, dict) for item in commands):
        raise ValueError("test receipt command evidence is invalid")
    names = [item.get("name") for item in commands]
    if any(type(name) is not str or not name for name in names):
        raise ValueError("test receipt command name is invalid")
    if len(names) != len(set(names)) or not REQUIRED_RECEIPT_COMMANDS.issubset(names):
        raise ValueError("test receipt is missing unique required release gates")
    if any(type(item.get("returnCode")) is not int or item["returnCode"] != 0 for item in commands):
        raise ValueError("test receipt contains a failed release gate")
    no_turn_gate = next(
        (item for item in commands if item.get("name") == NO_TURN_BROWSER_GATE_NAME),
        None,
    )
    if (
        no_turn_gate is None
        or no_turn_gate.get("requiredOutput") != NO_TURN_BROWSER_PASS_LINE
        or NO_TURN_BROWSER_PASS_LINE not in str(no_turn_gate.get("output", "")).splitlines()
    ):
        raise ValueError("test receipt lacks the exact 15-check no-TURN Chromium evidence")
    embedded_runtime_gate = next(
        (item for item in commands if item.get("name") == EMBEDDED_RUNTIME_BROWSER_GATE_NAME),
        None,
    )
    if (
        embedded_runtime_gate is None
        or embedded_runtime_gate.get("requiredOutput") != EMBEDDED_RUNTIME_BROWSER_PASS_LINE
        or EMBEDDED_RUNTIME_BROWSER_PASS_LINE not in str(embedded_runtime_gate.get("output", "")).splitlines()
    ):
        raise ValueError("test receipt lacks the exact embedded V3 browser runtime evidence")
    endpoint_r7_gate = next(
        (item for item in commands if item.get("name") == ENDPOINT_R7_BROWSER_GATE_NAME),
        None,
    )
    if (
        endpoint_r7_gate is None
        or endpoint_r7_gate.get("requiredOutput") != ENDPOINT_R7_BROWSER_PASS_LINE
        or ENDPOINT_R7_BROWSER_PASS_LINE not in str(endpoint_r7_gate.get("output", "")).splitlines()
    ):
        raise ValueError("test receipt lacks the exact embedded R7 endpoint runtime evidence")
    expected_client_digest = source_digest(expected_client_records)
    if (
        value.get("format") != TEST_RECEIPT_FORMAT
        or value.get("result") != "pass"
        or value.get("sourceDigest") != expected_source_digest
        or value.get("sourceUnchangedDuringTests") is not True
        or value.get("physicalPiContacted") is not False
        or value.get("clientSourceEvidence") != expected_client_records
        or value.get("clientSourceDigest") != expected_client_digest
    ):
        raise ValueError("test receipt is not a passing receipt for this exact source tree")
    return value
