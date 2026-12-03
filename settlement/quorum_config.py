# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Explicit gateway and node deployment configuration; never invents trust pins."""
import base64
import errno
import hashlib
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .config import SettlementConfig
from .contracts import SettlementError, digest_id, exact, identifier, integer, parse_json, require
from .quorum_executor import QuorumExecutor


def read_config(path):
    source = Path(path)
    require(source.is_absolute() and source.is_file() and source.stat().st_size <= 262144, "quorum-config-path-invalid", 503)
    return parse_json(source.read_bytes())


def validate_trust(value):
    exact(value, {"chainId", "genesisHash", "trustedHeight", "trustedHash", "trustedAt", "trustingPeriodMs"}, {"mode"})
    require(value.get("mode", "quorum") == "quorum", "quorum-trust-mode-invalid")
    require(type(value["chainId"]) is str and 1 <= len(value["chainId"].encode()) <= 50, "quorum-chain-id-invalid")
    digest_id(value["genesisHash"]); digest_id(value["trustedHash"])
    integer(value["trustedHeight"], 1); integer(value["trustedAt"])
    integer(value["trustingPeriodMs"], 1, 366 * 86400000)
    return dict(value)


async def start_quorum(app, path):
    value = read_config(path)
    if value.get("format") in ("particle-currency-quorum-gateway-v2", "particle-currency-quorum-node-v2"):
        return await start_particle_quorum(app, value)
    exact(value, {"format", "enabled", "networkId", "ledgerId", "rpcUrl", "trust"})
    require(value["format"] == "particle-currency-quorum-gateway-v1" and type(value["enabled"]) is bool, "quorum-gateway-config-invalid", 503)
    if not value["enabled"]:
        return None
    from .quorum_gateway import QuorumGateway
    gateway = QuorumGateway(value["rpcUrl"], validate_trust(value["trust"]), digest_id(value["ledgerId"]), identifier(value["networkId"]))
    await gateway.initialize()
    app.state.settlement = gateway
    app.state.quorum_gateway = gateway
    return gateway


async def stop_quorum(app):
    gateway = getattr(app.state, "quorum_gateway", None)
    if gateway is not None:
        await gateway.close()
        app.state.quorum_gateway = None
        if getattr(app.state, "settlement", None) is gateway:
            app.state.settlement = None
    runtime = getattr(app.state, "particle_consensus", None)
    if runtime is not None:
        await runtime.close()
        app.state.particle_consensus = None


def _particle_key(path):
    source = Path(path)
    require(source.is_absolute() and source.is_file() and not source.is_symlink(), "particle-validator-key-path-invalid", 503)
    with source.open("rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 4096, "particle-validator-key-invalid", 503)
        require(os.name != "posix" or before.st_mode & 0o077 == 0, "particle-validator-key-permissions", 503)
        raw = stream.read(4097)
        after = os.fstat(stream.fileno())
    require(len(raw) <= 4096 and (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns), "particle-validator-key-changed", 503)
    key = serialization.load_pem_private_key(raw, password=None)
    require(isinstance(key, ed25519.Ed25519PrivateKey), "particle-validator-ed25519-required", 503)
    return key


def _execution_config(settings):
    exact(settings, {"networkId", "databasePath", "asset", "treasuryPassportId", "genesisAmount", "policy", "operators", "transfersEnabled", "computeEnabled"},
          {"prs", "pricingPolicy", "bridges", "storageLimitBytes", "recoveryReserveBytes", "minFreeBytes", "networkPolicies", "pricingControllers"})
    path = Path(settings["databasePath"])
    require(path.is_absolute(), "quorum-paths-must-be-absolute", 503)
    require(type(settings["transfersEnabled"]) is bool and type(settings["computeEnabled"]) is bool, "feature-flags-invalid")
    # This compatibility object is never a signing authority for a quorum ledger.
    return SettlementConfig(settings["networkId"], path, ec.generate_private_key(ec.SECP256R1()), settings["asset"],
        settings["treasuryPassportId"], settings["genesisAmount"], settings["policy"], tuple(settings["operators"]),
        settings["transfersEnabled"], settings["computeEnabled"], settings.get("prs"), settings.get("storageLimitBytes", 1500000000),
        settings.get("recoveryReserveBytes", 134217728), settings.get("minFreeBytes", 20000000000), settings.get("pricingPolicy"),
        tuple(settings.get("bridges", ())), network_policies=tuple(settings.get("networkPolicies", ())),
        pricing_controllers=tuple(settings.get("pricingControllers", ())))


def _particle_executor(settings, financial_genesis, genesis):
    return QuorumExecutor(_execution_config(settings), financial_genesis,
                          chain_id=genesis["chainId"], genesis_time_ms=genesis["genesisTimeMs"])


async def start_particle_quorum(app, value):
    from .particle_finality import validate_trust as validate_particle_trust
    from .particle_gateway import ParticleGateway
    from .particle_runtime import ParticleRuntime
    require(type(value.get("enabled")) is bool and value.get("protocol") == "particle-bft-v1", "particle-quorum-config-invalid")
    runtime = gateway = None
    if value["format"] == "particle-currency-quorum-gateway-v2":
        exact(value, {"format", "enabled", "protocol", "networkId", "ledgerId", "endpoints", "trust"})
    else:
        exact(value, {"format", "enabled", "protocol", "settlement", "financialGenesis", "trust", "privateKeyFile", "peers"}, {"roundTimeoutMs"})
    trust = validate_particle_trust(value["trust"])
    if not value["enabled"]:
        return None
    try:
        if value["format"] == "particle-currency-quorum-node-v2":
            peers = value["peers"]
            require(type(peers) is list and len(peers) == 3, "particle-peer-membership-invalid")
            for peer in peers:
                exact(peer, {"validator", "url"})
            require(len({peer["validator"] for peer in peers}) == 3, "particle-peer-membership-invalid")
            executor = _particle_executor(value["settlement"], value["financialGenesis"], trust["genesis"])
            runtime = ParticleRuntime(executor, trust["genesis"], _particle_key(value["privateKeyFile"]),
                {peer["validator"]: peer["url"] for peer in peers},
                round_timeout=integer(value.get("roundTimeoutMs", 1000), 250, 30000) / 1000)
            await runtime.start()
            class LocalTransport:
                async def call(self, _url, packet):
                    return await runtime.rpc(packet)
            gateway = ParticleGateway(["http://127.0.0.1"], trust, trust["genesis"]["ledgerId"],
                                      executor.config.network_id, transport=LocalTransport())
        else:
            gateway = ParticleGateway(value["endpoints"], trust, value["ledgerId"], value["networkId"])
        await gateway.initialize()
    except BaseException:
        if gateway is not None:
            await gateway.close()
        if runtime is not None:
            await runtime.close()
        raise
    app.state.particle_consensus = runtime
    app.state.settlement = gateway
    app.state.quorum_gateway = gateway
    return gateway


@dataclass(frozen=True)
class QuorumNodeConfig:
    executor: QuorumExecutor
    approved_validators: tuple
    abci_port: int
    rpc_url: str
    comet_home: Path
    comet_binary: Path
    comet_binary_sha256: str


def _trusted_comet_directory(info):
    mode = stat.S_IMODE(info.st_mode)
    return (stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.geteuid())
            and (mode & 0o022 == 0 or info.st_uid == 0 and mode & stat.S_ISVTX != 0))


def _comet_executable_by_service(info):
    mode, effective_uid = stat.S_IMODE(info.st_mode), os.geteuid()
    if effective_uid == 0:
        return mode & 0o111 != 0
    if info.st_uid == effective_uid:
        return mode & stat.S_IXUSR != 0
    if info.st_gid in {os.getegid(), *os.getgroups()}:
        return mode & stat.S_IXGRP != 0
    return mode & stat.S_IXOTH != 0


def _open_comet_source(path):
    require(sys.platform == "linux" and path.is_absolute() and path.name and ".." not in path.parts,
            "quorum-comet-linux-path-required", 503)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    directory = None
    try:
        directory = os.open(path.anchor, flags | os.O_DIRECTORY)
        require(_trusted_comet_directory(os.fstat(directory)), "quorum-binary-path-permissions", 503)
        for component in path.parts[1:-1]:
            child = os.open(component, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
            require(_trusted_comet_directory(os.fstat(directory)), "quorum-binary-path-permissions", 503)
        return os.open(path.name, flags, dir_fd=directory)
    except OSError as error:
        raise SettlementError("quorum-comet-runtime-missing", 503) from error
    finally:
        if directory is not None:
            os.close(directory)


def _create_comet_memfd():
    base_flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    try:
        return os.memfd_create("particle-comet", base_flags | getattr(os, "MFD_EXEC", 0x0010))
    except OSError as error:
        if error.errno != errno.EINVAL:
            raise
        # MFD_EXEC was added after memfd itself; older supported Linux kernels
        # create executable memfds by default.
        return os.memfd_create("particle-comet", base_flags)


def _write_all(descriptor, value):
    remaining = memoryview(value)
    while remaining:
        written = os.write(descriptor, remaining)
        require(written > 0, "quorum-binary-copy-failed", 503)
        remaining = remaining[written:]


def _comet_source_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def verify_comet_binary(path, expected):
    """Return a sealed descriptor containing exactly the approved executable bytes."""
    require(type(expected) is str and re.fullmatch(r"[0-9a-f]{64}", expected), "quorum-binary-hash-required", 503)
    path = Path(path)
    source = sealed = None
    try:
        source = _open_comet_source(path)
        before = os.fstat(source)
        require(stat.S_ISREG(before.st_mode), "quorum-comet-runtime-missing", 503)
        require(before.st_uid in (0, os.geteuid()) and stat.S_IMODE(before.st_mode) & 0o022 == 0
                and _comet_executable_by_service(before), "quorum-binary-permissions", 503)
        require(0 < before.st_size <= 536870912, "quorum-binary-size-invalid", 503)
        sealed = _create_comet_memfd()
        source_digest, copied = hashlib.sha256(), 0
        while chunk := os.read(source, 1048576):
            copied += len(chunk)
            require(copied <= 536870912, "quorum-binary-size-invalid", 503)
            source_digest.update(chunk)
            _write_all(sealed, chunk)
        after = os.fstat(source)
        require(_comet_source_identity(before) == _comet_source_identity(after) and copied == before.st_size
                and source_digest.hexdigest() == expected, "quorum-binary-checksum-mismatch", 503)

        import fcntl
        os.fchmod(sealed, 0o500)
        seals = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
        fcntl.fcntl(sealed, fcntl.F_ADD_SEALS, seals)
        require(fcntl.fcntl(sealed, fcntl.F_GET_SEALS) & seals == seals, "quorum-binary-seal-failed", 503)
        readonly = os.open(f"/proc/self/fd/{sealed}", os.O_RDONLY | os.O_CLOEXEC)
        writable_info, readonly_info = os.fstat(sealed), os.fstat(readonly)
        if (readonly_info.st_dev, readonly_info.st_ino) != (writable_info.st_dev, writable_info.st_ino):
            os.close(readonly)
            require(False, "quorum-binary-copy-failed", 503)
        os.close(sealed)
        sealed = readonly
        os.lseek(sealed, 0, os.SEEK_SET)
        sealed_digest = hashlib.sha256()
        while chunk := os.read(sealed, 1048576):
            sealed_digest.update(chunk)
        require(os.fstat(sealed).st_size == before.st_size and sealed_digest.hexdigest() == expected,
                "quorum-binary-copy-failed", 503)
        os.lseek(sealed, 0, os.SEEK_SET)
        result, sealed = sealed, None
        return result
    except (AttributeError, OSError) as error:
        raise SettlementError("quorum-binary-immutable-copy-failed", 503) from error
    finally:
        if source is not None:
            os.close(source)
        if sealed is not None:
            os.close(sealed)


def load_node_config(path):
    from .quorum_gateway import CometRPC
    value = read_config(path)
    exact(value, {"format", "settlement", "genesis", "chainId", "genesisTimeMs", "approvedValidators", "abciPort", "rpcUrl", "cometHome", "cometBinary", "cometBinarySha256"})
    require(value["format"] == "particle-currency-quorum-node-v1", "quorum-node-config-invalid", 503)
    settings = exact(value["settlement"], {"networkId", "databasePath", "asset", "treasuryPassportId", "genesisAmount", "policy", "operators", "transfersEnabled", "computeEnabled"},
        {"prs", "pricingPolicy", "bridges", "storageLimitBytes", "recoveryReserveBytes", "minFreeBytes", "networkPolicies", "pricingControllers"})
    paths = [Path(settings["databasePath"]), Path(value["cometHome"]), Path(value["cometBinary"])]
    require(all(path.is_absolute() for path in paths), "quorum-paths-must-be-absolute", 503)
    require(paths[0] != paths[1] and paths[0] != paths[2], "quorum-paths-overlap", 503)
    config = _execution_config(settings)
    executor = QuorumExecutor(config, value["genesis"], chain_id=value["chainId"], genesis_time_ms=value["genesisTimeMs"])
    rows = value["approvedValidators"]
    require(type(rows) is list and 1 <= len(rows) <= 128, "quorum-approved-validators-invalid")
    approved = []
    for row in rows:
        exact(row, {"publicKeyBase64", "power"})
        try:
            key = base64.b64decode(row["publicKeyBase64"], validate=True)
        except (TypeError, ValueError) as error:
            raise ValueError("quorum-validator-key-invalid") from error
        require(len(key) == 32 and base64.b64encode(key).decode() == row["publicKeyBase64"], "quorum-validator-key-invalid")
        approved.append((key, integer(row["power"], 1)))
    require(len({key for key, _ in approved}) == len(approved) and sum(power for _, power in approved) <= ((1 << 63) - 1) // 8, "quorum-approved-validators-invalid")
    integer(value["abciPort"], 1024, 65535)
    CometRPC(value["rpcUrl"])
    require(type(value["cometBinarySha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", value["cometBinarySha256"]), "quorum-binary-hash-required", 503)
    return QuorumNodeConfig(executor, tuple(approved), value["abciPort"], value["rpcUrl"], paths[1], paths[2], value["cometBinarySha256"])
