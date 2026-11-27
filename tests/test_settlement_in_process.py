# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""The settlement ledger inside the Masterserver process: off by default, mounted only when configured."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from app.config import Config
from app.main import SETTLEMENT_PREFIX, create_app
from settlement.api import ROUTES
from settlement.contracts import content_id, signing_bytes
from settlement.identity import key_id, public_key_hex, verify


def _settlement_files(tmp_path, **overrides):
    key = ec.generate_private_key(ec.SECP256R1())
    key_path = tmp_path / "settlement-signing-key.pem"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    owner = key_id(public_key_hex(ec.generate_private_key(ec.SECP256R1())))
    value = {
        "enabled": True, "networkId": "masterserver-test", "databasePath": "ledger.sqlite3",
        "asset": {"format": "particle-currency-asset-v1", "id": "particle", "displayName": "Particle", "symbol": "P", "decimals": 2},
        "treasuryPassportId": owner, "genesisAmount": "1000",
        "policy": {"modes": {"batch": {"workerAmount": "7", "verifierAmount": "2", "deadlineMs": 10000, "refundDelayMs": 30000,
                                       "quoteTtlMs": 1000, "maximumLatencyMs": 50}},
                   "applications": [], "runtimeManifestDigest": "sha256:256:" + "b" * 64, "maximumInputBytes": 65536,
                   "maximumPendingJobs": 8, "maximumHeartbeatMs": 120000},
        "operators": [], "transfersEnabled": False, "computeEnabled": False,
    }
    value.update(overrides)
    config_path = tmp_path / "settlement.json"
    config_path.write_text(json.dumps(value), encoding="utf-8")
    return config_path, key_path, key


def _paths(app):
    def collect(routes):
        paths = set()
        for route in routes:
            if isinstance(getattr(route, "path", None), str):
                paths.add(route.path)
            original = getattr(route, "original_router", None)
            if original is not None:
                paths.update(collect(original.routes))
        return paths
    return collect(app.router.routes)


def test_settlement_is_off_by_default_and_mounts_nothing():
    with TestClient(create_app(Config())) as client:
        assert not any(path.startswith(SETTLEMENT_PREFIX) for path in _paths(client.app))
        assert client.get(f"{SETTLEMENT_PREFIX}/status").status_code == 404
        assert getattr(client.app.state, "settlement", None) is None


@pytest.mark.parametrize("persistent_writer", [False, True])
def test_configured_settlement_runs_its_ledger_in_the_masterserver_process(tmp_path, persistent_writer):
    config_path, key_path, key = _settlement_files(tmp_path)
    app = create_app(Config(settlement_config_file=str(config_path), settlement_key_file=str(key_path),
                            settlement_persistent_writer=persistent_writer))
    expected = {f"{SETTLEMENT_PREFIX}{path}" for path in ("/status", "/supply", "/manifest", *ROUTES)}
    default_paths = _paths(create_app(Config()))
    assert expected.isdisjoint(default_paths)
    assert _paths(app) == default_paths | expected
    with TestClient(app) as client:
        store = app.state.settlement.store
        assert store.persistent_writer is persistent_writer
        assert app.state.settlement_writer is (store if persistent_writer else None)
        response = client.get(f"{SETTLEMENT_PREFIX}/status")
        assert response.status_code == 200
        status = response.json()
        body = status["body"]
        service_key = public_key_hex(key)
        assert status["signerPublicKeyHex"] == service_key
        verify(service_key, status["signatureHex"], signing_bytes(body, "particle-currency.response.signature", body["format"]))
        assert body["networkId"] == "masterserver-test"
        assert body["result"]["servicePublicKeyHex"] == service_key
        manifest = client.get(f"{SETTLEMENT_PREFIX}/manifest")
        assert manifest.status_code == 200
        genesis = manifest.json()
        assert genesis["servicePublicKeyHex"] == service_key and genesis["networkId"] == body["networkId"]
        assert content_id(genesis, "particle-currency.ledger", "particle-currency-ledger-v1") == body["result"]["ledgerId"]
        # The ledger is the one file the process writes, beside its configuration.
        assert (tmp_path / "ledger.sqlite3").is_file()
        # The relay's promises are unchanged: they cover the rendezvous, State Channel and Atlas surfaces.
        capabilities = client.get("/v3/manifest").json()["payload"]["capabilities"]
        assert capabilities["stateless"] is True and capabilities["persistentRealmState"] is False
    assert app.state.settlement is None and app.state.settlement_writer is None
    if persistent_writer:
        with pytest.raises(RuntimeError, match="writer is unavailable"):
            with store.transaction():
                pytest.fail("retired settlement writer admitted new work")


def test_settlement_requests_have_their_own_budget(tmp_path):
    config_path, key_path, _ = _settlement_files(tmp_path)
    app = create_app(Config(settlement_config_file=str(config_path), settlement_key_file=str(key_path),
                            settlement_rate_burst=2, settlement_rate_per_second=0.001))
    with TestClient(app) as client:
        assert client.get(f"{SETTLEMENT_PREFIX}/status").status_code == 200
        assert client.post(f"{SETTLEMENT_PREFIX}/wallet/snapshot", json={}).status_code == 400
        limited = client.get(f"{SETTLEMENT_PREFIX}/status")
        assert limited.status_code == 429
        assert limited.headers["retry-after"] == "1"
        # The relay's own budgets are untouched by settlement traffic.
        assert client.get("/v3/manifest").status_code == 200
    assert app.state.metrics.snapshot()["counters"]["settlement_rate_rejections"] == 1


def test_settlement_configuration_fails_the_start_when_incomplete(tmp_path):
    config_path, key_path, _ = _settlement_files(tmp_path)
    with pytest.raises(ValueError, match="PARTICLE_SETTLEMENT_KEY_FILE"):
        Config(settlement_config_file=str(config_path))
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="readable JSON"):
        create_app(Config(settlement_config_file=str(broken), settlement_key_file=str(key_path)))
    (tmp_path / "disabled").mkdir()
    disabled, _, _ = _settlement_files(tmp_path / "disabled", enabled=False)
    with pytest.raises(ValueError, match="enabled settlement object"):
        create_app(Config(settlement_config_file=str(disabled), settlement_key_file=str(key_path)))
    missing_key = create_app(Config(settlement_config_file=str(config_path), settlement_key_file=str(tmp_path / "absent.pem")))
    with pytest.raises(OSError):
        with TestClient(missing_key):
            pass


def test_settlement_imports_from_the_deployed_layout(tmp_path):
    # The archive holds app/ and settlement/ side by side, as /opt/particle-masterserver does.
    root = Path(__file__).resolve().parents[1]
    for name in ("app", "settlement"):
        shutil.copytree(root / name, tmp_path / name, ignore=shutil.ignore_patterns("__pycache__"))
    child = subprocess.run(
        [sys.executable, "-B", "-c", "import settlement.api, settlement.identity; print(settlement.identity._path)"],
        cwd=tmp_path, capture_output=True, text=True, timeout=60,
    )
    assert child.returncode == 0, child.stderr
    assert Path(child.stdout.strip()).resolve() == (tmp_path / "app" / "session_crypto.py").resolve()
