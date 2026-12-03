# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Run one ABCI replica and its pinned CometBFT child under a storage supervisor."""
import argparse
import asyncio
import logging
import os
import signal
import sys
import importlib.util
from pathlib import Path
from urllib.parse import urlsplit

from .contracts import require
from .quorum_abci import ABCIApplication, COMET_VERSION
from .quorum_config import load_node_config, verify_comet_binary

logger = logging.getLogger(__name__)


def require_supervisor(config, abci_only):
    qualification = os.environ.get("PARTICLE_QUORUM_QUALIFICATION_ROOT")
    if abci_only and qualification and os.environ.get("PARTICLE_QUORUM_QUALIFICATION_PID") == str(os.getppid()):
        root = Path(qualification).resolve(strict=True)
        require((root / "qualification-owner.json").is_file()
                and all(path.resolve().is_relative_to(root) for path in (config.executor.config.database_path, config.comet_home)),
                "quorum-qualification-root-invalid", 503)
        return
    path = Path(__file__).resolve().parents[1] / "deployment" / "realm-network-v3" / "storage_guard.py"
    spec = importlib.util.spec_from_file_location("particle_quorum_storage_guard", path)
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    guard.require_admission("quorum")
    policy = Path(os.environ.get("PARTICLE_STORAGE_POLICY_FILE", ""))
    require(policy.is_absolute(), "quorum-storage-policy-required", 503)
    roots, _, _ = guard.load_policy(policy)
    require(all(any(path.resolve().is_relative_to(root.resolve()) for root in roots)
                for path in (config.executor.config.database_path, config.comet_home)), "quorum-output-root-unregistered", 503)


async def stop_child(process):
    if process is None or process.returncode is not None:
        return
    process.terminate()
    try:
        await asyncio.wait_for(process.wait(), 5)
    except TimeoutError:
        process.kill()
        await process.wait()


async def _start_verified_comet(descriptor, *arguments, **options):
    return await asyncio.create_subprocess_exec(
        f"/proc/self/fd/{descriptor}", *arguments, pass_fds=(descriptor,), **options)


async def run(config, *, abci_only=False):
    require_supervisor(config, abci_only)
    comet_descriptor = verify_comet_binary(config.comet_binary, config.comet_binary_sha256)
    try:
        executor = config.executor
        await executor.open()
        application = ABCIApplication(executor, config.approved_validators)
        stopped, child = asyncio.Event(), None
        loop = asyncio.get_running_loop()
        for name in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(name, stopped.set)
            except (NotImplementedError, RuntimeError):
                pass
        try:
            await application.start(config.abci_port)
            logger.info("Quorum ABCI listening on loopback port=%s chain=%s", config.abci_port, executor.chain_id)
            if abci_only:
                await stopped.wait()
                return 0
            require(config.comet_home.is_dir(), "quorum-comet-runtime-missing", 503)
            version = await _start_verified_comet(comet_descriptor, "version", stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT)
            try:
                output = await asyncio.wait_for(version.stdout.read(1025), 5)
                require(len(output) <= 1024 and output.decode().strip() == COMET_VERSION, "quorum-comet-version-mismatch", 503)
                require(await asyncio.wait_for(version.wait(), 5) == 0, "quorum-comet-version-failed", 503)
            finally:
                await stop_child(version)
            rpc = urlsplit(config.rpc_url)
            endpoint = f"[{rpc.hostname}]:{rpc.port}" if ":" in rpc.hostname else f"{rpc.hostname}:{rpc.port}"
            child = await _start_verified_comet(comet_descriptor, "start", "--home", str(config.comet_home),
                "--proxy_app", f"tcp://127.0.0.1:{config.abci_port}", "--abci", "socket", "--rpc.laddr", "tcp://" + endpoint)
            waiting = [asyncio.create_task(stopped.wait()), asyncio.create_task(child.wait())]
            done, pending = await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            return child.returncode or 0 if child.returncode is not None else 0
        finally:
            await stop_child(child)
            await application.close()
            executor.abort()
            executor.store.close()
    finally:
        os.close(comet_descriptor)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--abci-only", action="store_true", help="Run only ABCI, for an externally supervised CometBFT process")
    parser.add_argument("--configuration-hash", action="store_true", help="Print the immutable InitChain app_state commitment without opening storage")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    config = load_node_config(args.config)
    if args.configuration_hash:
        print(config.executor.configuration_hash)
        return 0
    return asyncio.run(run(config, abci_only=args.abci_only))


if __name__ == "__main__":
    sys.exit(main())
