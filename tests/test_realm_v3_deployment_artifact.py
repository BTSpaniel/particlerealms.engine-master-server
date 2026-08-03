# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
DEPLOYMENT = ROOT / "deployment" / "realm-network-v3"


def _load(name: str):
    sys.path.insert(0, str(DEPLOYMENT))
    try:
        spec = importlib.util.spec_from_file_location(name, DEPLOYMENT / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(DEPLOYMENT))


def _passing_receipt(common, *, digest=None, client_records=None):
    if client_records is None:
        client_records, _ = common.client_source_evidence()
    if digest is None:
        _, digest = common.current_source_inventory()
    return {
        "format": common.TEST_RECEIPT_FORMAT,
        "createdAt": "2026-07-26T00:00:00+00:00",
        "result": "pass",
        "sourceDigest": digest,
        "sourceUnchangedDuringTests": True,
        "clientSourceEvidence": client_records,
        "clientSourceDigest": common.source_digest(client_records),
        "physicalPiContacted": False,
        "commands": [
            {"name": "masterserver-pytest", "returnCode": 0},
            {"name": "mesh-evidence-pytest", "returnCode": 0},
            {"name": "live-v3-browser-gate", "returnCode": 0},
            {
                "name": common.EMBEDDED_RUNTIME_BROWSER_GATE_NAME,
                "returnCode": 0,
                "requiredOutput": common.EMBEDDED_RUNTIME_BROWSER_PASS_LINE,
                "output": common.EMBEDDED_RUNTIME_BROWSER_PASS_LINE + "\n",
            },
            {
                "name": common.ENDPOINT_R7_BROWSER_GATE_NAME,
                "returnCode": 0,
                "requiredOutput": common.ENDPOINT_R7_BROWSER_PASS_LINE,
                "output": common.ENDPOINT_R7_BROWSER_PASS_LINE + "\n",
            },
            {
                "name": common.NO_TURN_BROWSER_GATE_NAME,
                "returnCode": 0,
                "requiredOutput": common.NO_TURN_BROWSER_PASS_LINE,
                "output": common.NO_TURN_BROWSER_PASS_LINE + "\n",
            },
            {"name": "post-cutover-local-smoke", "returnCode": 0},
            {"name": "local-v3-128-gate", "returnCode": 0},
        ],
    }


def test_environment_delta_preserves_secrets_and_adds_only_bounded_v3_values(tmp_path):
    module = _load("apply_env_delta")
    source = tmp_path / "current.env"
    destination = tmp_path / "next.env"
    source.write_text(
        "PARTICLE_SIGNING_KEY_FILE=/etc/particle-masterserver/node-signing-key.pem\n"
        "PARTICLE_METRICS_TOKEN=a-secret-value-that-must-remain-byte-for-byte\n"
        "PARTICLE_NODE_MESH_ENABLED=false\n",
        encoding="utf-8",
    )
    module.apply_delta(
        source,
        destination,
        public_v3_ws_url="wss://discovery.particlerealms.online/v3/ws",
        advertise_v3="true",
        atlas_enabled="true",
        atlas_mesh_enabled="false",
        turn_mode="disabled",
    )
    result = destination.read_text(encoding="utf-8")
    assert "PARTICLE_METRICS_TOKEN=a-secret-value-that-must-remain-byte-for-byte" in result
    assert "PARTICLE_ADVERTISE_V3=true" in result
    assert "PARTICLE_V3_ATLAS_ENABLED=true" in result
    assert "PARTICLE_TURN_DISABLED=true" in result
    assert "PARTICLE_READINESS_REQUIRE_TURN=false" in result
    assert "PARTICLE_PUBLIC_V3_WS_URL=wss://discovery.particlerealms.online/v3/ws" in result
    assert source.read_text(encoding="utf-8").count("PARTICLE_ADVERTISE_V3") == 0


@pytest.mark.parametrize(
    "url",
    (
        "http://discovery.particlerealms.online/v3/ws",
        "wss://user@discovery.particlerealms.online/v3/ws",
        "wss://discovery.particlerealms.online/v2/ws",
        "wss://discovery.particlerealms.online/v3/ws?token=secret",
    ),
)
def test_environment_delta_rejects_unsafe_or_wrong_v3_endpoints(tmp_path, url):
    module = _load("apply_env_delta")
    source = tmp_path / "current.env"
    source.write_text("PARTICLE_NODE_MESH_ENABLED=false\n", encoding="utf-8")
    with pytest.raises(ValueError):
        module.apply_delta(
            source,
            tmp_path / "next.env",
            public_v3_ws_url=url,
            advertise_v3="true",
            atlas_enabled="false",
            atlas_mesh_enabled="false",
            turn_mode="disabled",
        )


def test_environment_delta_preserves_relay_readiness_and_requires_explicit_turn_mode(tmp_path):
    module = _load("apply_env_delta")
    source = tmp_path / "current.env"
    source.write_text(
        "PARTICLE_READINESS_REQUIRE_TURN=true\n"
        "PARTICLE_TURN_DISABLED=true\n",
        encoding="utf-8",
    )
    destination = tmp_path / "next.env"
    module.apply_delta(
        source,
        destination,
        public_v3_ws_url="wss://discovery.particlerealms.online/v3/ws",
        advertise_v3="true",
        atlas_enabled="false",
        atlas_mesh_enabled="false",
        turn_mode="cloudflare",
    )
    result = destination.read_text(encoding="utf-8")
    assert "PARTICLE_TURN_DISABLED=false" in result
    assert "PARTICLE_READINESS_REQUIRE_TURN=true" in result
    with pytest.raises(ValueError, match="TURN mode"):
        module.apply_delta(
            source,
            tmp_path / "invalid.env",
            public_v3_ws_url="wss://discovery.particlerealms.online/v3/ws",
            advertise_v3="true",
            atlas_enabled="false",
            atlas_mesh_enabled="false",
            turn_mode="automatic",
        )


def test_rollback_darkening_preserves_provider_and_readiness_bytes(tmp_path):
    module = _load("apply_env_delta")
    source = tmp_path / "backed-up.env"
    destination = tmp_path / "rollback.env"
    original = (
        b"# rollback provider fidelity\r\n"
        b"PARTICLE_TURN_DISABLED=true\r\n"
        b"PARTICLE_READINESS_REQUIRE_TURN=false\r\n"
        b"PARTICLE_CLOUDFLARE_TURN_KEY_ID=11111111111111111111111111111111\r\n"
        + b"PARTICLE_CLOUDFLARE_TURN_API_TOKEN=" + (b"A" * 64) + b"\r\n"
        b"PARTICLE_TURN_SHARED_SECRET=byte-faithful-legacy-secret\r\n"
        b"PARTICLE_TURN_SERVERS_JSON=[]\r\n"
        b"PARTICLE_ADVERTISE_V3=true\r\n"
        b"PARTICLE_V3_ATLAS_ENABLED=true\r\n"
        b"PARTICLE_V3_ATLAS_MESH_ENABLED=true\r\n"
    )
    source.write_bytes(original)

    module.apply_v3_dark_rollback(source, destination)

    expected = (
        original
        .replace(b"PARTICLE_ADVERTISE_V3=true", b"PARTICLE_ADVERTISE_V3=false")
        .replace(b"PARTICLE_V3_ATLAS_ENABLED=true", b"PARTICLE_V3_ATLAS_ENABLED=false")
        .replace(b"PARTICLE_V3_ATLAS_MESH_ENABLED=true", b"PARTICLE_V3_ATLAS_MESH_ENABLED=false")
    )
    assert destination.read_bytes() == expected
    assert source.read_bytes() == original


def test_rollback_darkening_appends_only_missing_v3_dark_flags(tmp_path):
    module = _load("apply_env_delta")
    source = tmp_path / "legacy.env"
    destination = tmp_path / "rollback.env"
    original = b"PARTICLE_TURN_DISABLED=false\nPARTICLE_READINESS_REQUIRE_TURN=true"
    source.write_bytes(original)

    module.apply_v3_dark_rollback(source, destination)

    assert destination.read_bytes() == original + (
        b"\nPARTICLE_ADVERTISE_V3=false\n"
        b"PARTICLE_V3_ATLAS_ENABLED=false\n"
        b"PARTICLE_V3_ATLAS_MESH_ENABLED=false\n"
    )


def test_cloudflare_turn_installer_replaces_complete_pair_atomically_and_preserves_rollback(tmp_path):
    module = _load("configure_cloudflare_turn")
    env_file = tmp_path / "particle-masterserver.env"
    original = (
        "# existing configuration remains authoritative\n"
        "PARTICLE_METRICS_TOKEN=a-secret-value-that-must-remain-byte-for-byte\n"
        "PARTICLE_CLOUDFLARE_TURN_KEY_ID=00000000000000000000000000000000\n"
        "PARTICLE_CLOUDFLARE_TURN_API_TOKEN=" + "A" * 64 + "\n"
        "PARTICLE_TURN_SHARED_SECRET=rollback-coturn-secret\n"
    )
    env_file.write_text(original, encoding="utf-8")
    os.chmod(env_file, 0o600)

    backup_id = module.install_credentials(
        env_file,
        tmp_path / "backups",
        "1" * 32,
        "b" * 64,
        timestamp="20260726T230000Z",
        require_root_owner=False,
    )

    assert backup_id == "20260726T230000Z"
    result = env_file.read_text(encoding="utf-8")
    assert "PARTICLE_CLOUDFLARE_TURN_KEY_ID=" + "1" * 32 in result
    assert "PARTICLE_CLOUDFLARE_TURN_API_TOKEN=" + "b" * 64 in result
    assert "PARTICLE_METRICS_TOKEN=a-secret-value-that-must-remain-byte-for-byte" in result
    assert "PARTICLE_TURN_SHARED_SECRET=rollback-coturn-secret" in result
    backup = tmp_path / "backups" / backup_id / env_file.name
    assert backup.read_text(encoding="utf-8") == original


@pytest.mark.parametrize(
    ("key_id", "token"),
    (("!" * 32, "b" * 64), ("1" * 31, "b" * 64), ("1" * 32, "!" * 64), ("1" * 32, "b" * 63)),
)
def test_cloudflare_turn_installer_rejects_invalid_pairs_without_mutation(tmp_path, key_id, token):
    module = _load("configure_cloudflare_turn")
    env_file = tmp_path / "particle-masterserver.env"
    env_file.write_text("PARTICLE_NODE_ID=particle-node-ca-1\n", encoding="utf-8")
    os.chmod(env_file, 0o600)

    with pytest.raises(ValueError):
        module.install_credentials(
            env_file,
            tmp_path / "backups",
            key_id,
            token,
            require_root_owner=False,
        )

    assert env_file.read_text(encoding="utf-8") == "PARTICLE_NODE_ID=particle-node-ca-1\n"
    assert not (tmp_path / "backups").exists()


def test_cloudflare_turn_installer_hides_both_prompts_and_rejects_rendered_overflow(tmp_path):
    module = _load("configure_cloudflare_turn")
    source = (DEPLOYMENT / "configure_cloudflare_turn.py").read_text(encoding="utf-8")
    assert "input(" not in source
    assert source.count("getpass.getpass(") == 3

    env_file = tmp_path / "particle-masterserver.env"
    env_file.write_bytes(b"#" + (b"x" * (module.MAX_ENV_BYTES - 2)) + b"\n")
    os.chmod(env_file, 0o600)
    with pytest.raises(ValueError, match="updated environment file exceeds"):
        module.install_credentials(
            env_file,
            tmp_path / "backups",
            "1" * 32,
            "b" * 64,
            require_root_owner=False,
        )
    assert not (tmp_path / "backups").exists()


def test_release_builder_emits_verifiable_immutable_archive_without_keys(tmp_path):
    common = _load("release_common")
    receipt = tmp_path / "receipt.json"
    receipt.write_text(json.dumps(_passing_receipt(common)), encoding="utf-8")
    completed = subprocess.run(
        [
            sys.executable,
            str(DEPLOYMENT / "build_release.py"),
            "--version", "2026.07.26-r4-test",
            "--test-receipt", str(receipt),
            "--output-dir", str(tmp_path / "dist"),
        ],
        cwd=ROOT.parent,
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    archive = next((tmp_path / "dist").glob("*.tar.gz"))
    external = next((tmp_path / "dist").glob("*.manifest.json"))
    checksum = next((tmp_path / "dist").glob("*.sha256"))
    external_value = json.loads(external.read_text(encoding="utf-8"))
    assert external_value["format"] == common.ARCHIVE_MANIFEST_FORMAT
    assert len(external_value["sha256"]) == 64
    assert external_value["clientSourceEvidence"] == common.client_source_evidence()[0]
    assert archive.name in checksum.read_text(encoding="ascii")
    extracted = tmp_path / "extracted"
    with tarfile.open(archive, "r:gz") as handle:
        members = handle.getmembers()
        assert not any("node-signing-key.pem" in item.name or item.name.endswith(".key") for item in members)
        assert not any("/engine/" in item.name for item in members)
        handle.extractall(extracted, filter="data")
    bundle_root = next(extracted.iterdir())
    internal = json.loads((bundle_root / "RELEASE-MANIFEST.json").read_text(encoding="utf-8"))
    assert internal["format"] == common.RELEASE_MANIFEST_FORMAT
    assert internal["clientSourceEvidence"] == external_value["clientSourceEvidence"]
    assert internal["clientSourceDigest"] == external_value["clientSourceDigest"]
    verified = subprocess.run(
        [
            sys.executable,
            str(bundle_root / "Masterserver/deployment/realm-network-v3/verify_bundle.py"),
            str(bundle_root),
            "--expected-version", "2026.07.26-r4-test",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert verified.returncode == 0, verified.stdout + verified.stderr


def test_receipt_requires_the_exact_recorded_13_check_chromium_gate():
    common = _load("release_common")
    client_records, _ = common.client_source_evidence()
    _, digest = common.current_source_inventory()

    missing = _passing_receipt(common, digest=digest, client_records=client_records)
    missing["commands"] = [
        command for command in missing["commands"]
        if command["name"] != common.NO_TURN_BROWSER_GATE_NAME
    ]
    with pytest.raises(ValueError, match="required release gates"):
        common.validate_test_receipt(
            missing,
            expected_source_digest=digest,
            expected_client_records=client_records,
        )

    wrong_count = _passing_receipt(common, digest=digest, client_records=client_records)
    gate = next(
        command for command in wrong_count["commands"]
        if command["name"] == common.NO_TURN_BROWSER_GATE_NAME
    )
    gate["output"] = "tests/network/no-turn-browser-test.html: PASSED 12 checks passed\n"
    with pytest.raises(ValueError, match="exact 13-check"):
        common.validate_test_receipt(
            wrong_count,
            expected_source_digest=digest,
            expected_client_records=client_records,
        )


def test_receipt_requires_the_exact_embedded_v3_browser_runtime_gate():
    common = _load("release_common")
    client_records, _ = common.client_source_evidence()
    _, digest = common.current_source_inventory()
    receipt = _passing_receipt(common, digest=digest, client_records=client_records)
    gate = next(
        command for command in receipt["commands"]
        if command["name"] == common.EMBEDDED_RUNTIME_BROWSER_GATE_NAME
    )
    gate["output"] = "tests/network/particle-network-v3-runtime-test.html: PASSED 28 checks passed\n"
    with pytest.raises(ValueError, match="embedded V3 browser runtime"):
        common.validate_test_receipt(
            receipt,
            expected_source_digest=digest,
            expected_client_records=client_records,
        )


def test_receipt_requires_the_exact_embedded_r7_endpoint_runtime_gate():
    common = _load("release_common")
    client_records, _ = common.client_source_evidence()
    _, digest = common.current_source_inventory()
    receipt = _passing_receipt(common, digest=digest, client_records=client_records)
    gate = next(
        command for command in receipt["commands"]
        if command["name"] == common.ENDPOINT_R7_BROWSER_GATE_NAME
    )
    gate["output"] = "tests/network/particle-endpoint-r7-runtime-test.html: PASSED 7 R7 endpoint checks passed\n"
    with pytest.raises(ValueError, match="embedded R7 endpoint runtime"):
        common.validate_test_receipt(
            receipt,
            expected_source_digest=digest,
            expected_client_records=client_records,
        )


def test_receipt_schema_v1_is_stale_and_rejected():
    common = _load("release_common")
    client_records, _ = common.client_source_evidence()
    _, digest = common.current_source_inventory()
    receipt = _passing_receipt(common, digest=digest, client_records=client_records)
    receipt["format"] = "realm-network-v3-test-receipt/1"
    with pytest.raises(ValueError, match="exact source tree"):
        common.validate_test_receipt(
            receipt,
            expected_source_digest=digest,
            expected_client_records=client_records,
        )


def test_changed_client_source_invalidates_its_existing_receipt(tmp_path, monkeypatch):
    common = _load("release_common")
    monkeypatch.setattr(common, "REPO_ROOT", tmp_path)
    for index, relative in enumerate(common.CLIENT_SOURCE_EVIDENCE_PATHS):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f"frozen-client-evidence-{index}\n".encode("utf-8"))

    before_records, _ = common.client_source_evidence()
    release_record = {
        "path": "Masterserver/app/example.py",
        "bytes": 1,
        "sha256": common.sha256_bytes(b"x"),
    }
    before_digest = common.source_digest([release_record, *before_records])
    receipt = _passing_receipt(
        common,
        digest=before_digest,
        client_records=before_records,
    )

    changed = tmp_path / common.CLIENT_SOURCE_EVIDENCE_PATHS[0]
    changed.write_bytes(changed.read_bytes() + b"changed-after-test\n")
    after_records, _ = common.client_source_evidence()
    after_digest = common.source_digest([release_record, *after_records])
    with pytest.raises(ValueError, match="exact source tree"):
        common.validate_test_receipt(
            receipt,
            expected_source_digest=after_digest,
            expected_client_records=after_records,
        )


def test_recorder_marks_missing_required_browser_summary_as_failure(monkeypatch):
    module = _load("record_local_tests")
    monkeypatch.setattr(
        module.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0],
            0,
            stdout="tests/network/no-turn-browser-test.html: PASSED 12 checks passed\n",
            stderr="",
        ),
    )
    result = module._run(
        module.NO_TURN_BROWSER_GATE_NAME,
        [sys.executable, "fake-runner.py"],
        1,
        required_output=module.NO_TURN_BROWSER_PASS_LINE,
    )
    assert result["returnCode"] == 1
    assert "Required release-gate output was not observed" in result["output"]


def test_client_evidence_is_bound_but_not_packaged_into_the_pi_archive():
    common = _load("release_common")
    release_paths = {common.archive_relative_path(path) for path in common.release_files()}
    evidence_paths = {
        common.archive_relative_path(path) for path in common.client_source_evidence_files()
    }
    assert evidence_paths == set(common.CLIENT_SOURCE_EVIDENCE_PATHS)
    assert release_paths.isdisjoint(evidence_paths)
    records, _ = common.current_source_inventory()
    assert evidence_paths.issubset({record["path"] for record in records})


def test_release_secret_guard_rejects_real_cloudflare_turn_tokens_but_allows_placeholder():
    common = _load("release_common")
    placeholder = b"PARTICLE_CLOUDFLARE_TURN_API_TOKEN=replace-with-64-character-turn-key-api-token\n"
    assignment = b"PARTICLE_CLOUDFLARE_TURN_API_TOKEN=" + (b"a" * 64) + b"\n"
    bearer = b"Authorization: Bearer " + (b"Z" * 64) + b"\n"
    commented_assignment = b"PARTICLE_CLOUDFLARE_TURN_API_TOKEN='" + (b"q" * 64) + b"' # real\n"
    shell_reference = b"Authorization: Bearer $PARTICLE_CLOUDFLARE_TURN_API_TOKEN\n"

    assert common.contains_cloudflare_turn_secret(placeholder) is False
    assert common.contains_cloudflare_turn_secret(shell_reference) is False
    assert common.contains_cloudflare_turn_secret(assignment) is True
    assert common.contains_cloudflare_turn_secret(bearer) is True
    assert common.contains_cloudflare_turn_secret(commented_assignment) is True


def test_cloudflare_v3_method_boundary_preserves_browser_cors_preflight():
    rules = json.loads(
        (DEPLOYMENT / "config" / "cloudflare-waf-v3-rules.json").read_text(encoding="utf-8")
    )
    boundary = next(
        item for item in rules["routeClasses"] if item["name"] == "particle-v3-method-boundary"
    )
    assert boundary["action"] == "block"
    assert 'http.request.method in {"GET" "POST" "OPTIONS"}' in boundary["expression"]


def test_cloudflare_state_channel_routes_are_bounded_and_preserve_cors_preflight():
    rules = json.loads(
        (DEPLOYMENT / "config" / "cloudflare-waf-v3-rules.json").read_text(encoding="utf-8")
    )
    by_name = {item["name"]: item for item in rules["routeClasses"]}
    lease = by_name["particle-v3-state-channel-lease"]
    state_http = by_name["particle-state-channel-http"]
    boundary = by_name["particle-state-channel-method-boundary"]
    assert lease["action"] == "rate_limit"
    assert lease["requestsPerMinutePerIp"] == 120
    assert state_http["action"] == "rate_limit"
    assert state_http["requestsPerMinutePerIp"] == 1200
    assert boundary["action"] == "block"
    assert 'http.request.method in {"GET" "POST" "OPTIONS"}' in boundary["expression"]


def test_post_deploy_smoke_requires_safe_cloudflare_turn_transport_set(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT.parent))
    module = _load("scripts/post_deploy_smoke")
    monkeypatch.setattr(module, "_new_identity", lambda: (None, b"\x04" + b"\x00" * 64))
    urls = [
        "turn:turn.cloudflare.com:3478?transport=udp",
        "turn:turn.cloudflare.com:3478?transport=tcp",
        "turn:turn.cloudflare.com:80?transport=tcp",
        "turns:turn.cloudflare.com:5349?transport=tcp",
        "turns:turn.cloudflare.com:443?transport=tcp",
    ]

    def fake_json(url, *, body=None, expected=200):
        if url.endswith("/v2/admission"):
            return {"grant": {"token": "bounded-test-grant"}}
        return {
            "iceServers": [{"urls": urls, "username": "short-lived-user", "credential": "short-lived-secret"}],
            "expiresAt": 2_147_483_647,
        }

    monkeypatch.setattr(module, "_json", fake_json)
    assert module._turn_smoke("http://127.0.0.1:8080") == "cloudflare"

    urls.append("turn:turn.cloudflare.com:53?transport=udp")
    with pytest.raises(RuntimeError, match="port 53"):
        module._turn_smoke("http://127.0.0.1:8080")


def test_post_deploy_smoke_accepts_only_the_explicit_direct_stun_contract(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT.parent))
    module = _load("scripts/post_deploy_smoke")
    monkeypatch.setattr(module, "_new_identity", lambda: (None, b"\x04" + b"\x00" * 64))
    payload = {
        "iceServers": [{
            "urls": [
                "stun:stun.cloudflare.com:3478",
                "stun:stun.l.google.com:19302",
            ],
        }],
        "expiresAt": 2_147_483_647,
        "relayAvailable": False,
        "mode": "direct",
    }

    def fake_json(url, *, body=None, expected=200):
        if url.endswith("/v2/admission"):
            return {"grant": {"token": "bounded-test-grant"}}
        return payload

    monkeypatch.setattr(module, "_json", fake_json)
    assert module._turn_smoke("http://127.0.0.1:8080") == "direct"

    payload["relayAvailable"] = True
    with pytest.raises(RuntimeError, match="STUN-only contract"):
        module._turn_smoke("http://127.0.0.1:8080")


def test_operator_scripts_are_path_bounded_and_preflight_is_non_mutating():
    preflight = (DEPLOYMENT / "scripts" / "preflight.sh").read_text(encoding="utf-8")
    cutover = (DEPLOYMENT / "scripts" / "cutover.sh").read_text(encoding="utf-8")
    rollback = (DEPLOYMENT / "scripts" / "rollback.sh").read_text(encoding="utf-8")
    active_preflight = "\n".join(
        line for line in preflight.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )
    for forbidden in ("rm -rf", "systemctl stop", "systemctl restart", "mkdir ", "install -d", "mv --", "cp -a", "sed -i", "tee "):
        assert forbidden not in active_preflight
    assert 'CURRENT="/opt/particle-masterserver"' in cutover
    assert 'STAGE="/opt/.particle-masterserver-stage-$VERSION"' in cutover
    assert 'mv -- "$CURRENT" "$BACKUP/app"' in cutover
    assert "PARTICLE_ADVERTISE_V3=true" in (DEPLOYMENT / "config" / "realm-network-v3.env.delta").read_text(encoding="utf-8")
    assert "--rollback-v3-dark" in rollback
    assert "--turn-mode legacy" not in rollback
    assert "--advertise-v3 false" not in rollback
    assert "rm -rf" not in cutover + rollback
    assert "/etc/particle-masterserver" in preflight
    assert "timeout --signal=TERM --kill-after=2s 12s" in preflight
    assert "urllib.request.ProxyHandler({})" in preflight
    assert "RejectRedirects" in preflight
    assert 'set(parameters) != {"transport"}' in preflight
    assert "managed Cloudflare TURN is authoritative" in preflight
    assert "explicit direct/STUN-only mode selected" in preflight
    assert "--require-cloudflare-turn" not in preflight + cutover
    assert '--turn-mode "$TURN_MODE"' in cutover
    assert "--expect-turn-mode" in cutover
    direct_branch = preflight.split('if [[ "$TURN_MODE" == "disabled" ]]', 1)[1].split(
        'elif [[ "$TURN_MODE" == "cloudflare" ]]', 1
    )[0]
    assert "Cloudflare TURN key ID" not in direct_branch
    assert "credential-generation" not in direct_branch


def test_frozen_aarch64_locks_remain_in_the_release_policy():
    common = _load("release_common")
    paths = {common.archive_relative_path(path) for path in common.release_files()}
    assert "Masterserver/requirements-pi.lock" in paths
    assert "Masterserver/requirements.lock" in paths
    assert "Masterserver/requirements-pi313-uvloop.lock" in paths
