# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Post-cutover V1/V2/V3, connectivity, Atlas, metrics, and two-peer smoke."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlsplit
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bounded_process import run_bounded


MAX_RESPONSE_BYTES = 65_536


def _request(url: str, *, body: dict | None = None, token: str = "") -> tuple[int, bytes]:
    headers = {"User-Agent": "RealmNetworkV3CutoverSmoke/1"}
    data = None
    if body is not None:
        data = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers)
    try:
        response = urllib.request.urlopen(request, timeout=10)  # noqa: S310 - operator-selected release endpoint
    except urllib.error.HTTPError as exc:
        raw = exc.read(MAX_RESPONSE_BYTES + 1)
        return exc.code, raw
    with response:
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError(f"oversized response from {url}")
        return response.status, raw


def _json(url: str, *, body: dict | None = None, expected: int = 200) -> dict:
    status, raw = _request(url, body=body)
    if status != expected:
        raise RuntimeError(f"{url} returned HTTP {status}, expected {expected}")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{url} returned invalid JSON") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"{url} did not return a JSON object")
    return value


def _derive_pin(signing_key_file: Path) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    private_key = serialization.load_pem_private_key(signing_key_file.read_bytes(), password=None)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):
        raise RuntimeError("configured signing key is not an unencrypted P-256 key")
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return hashlib.sha256(public_raw).hexdigest()


def _new_identity():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return private_key, public_raw


def _sign(private_key, value: bytes) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric import utils as ec_utils

    der = private_key.sign(value, ec.ECDSA(hashes.SHA256()))
    r, s = ec_utils.decode_dss_signature(der)
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def _verify_manifests(base_url: str, pin: str, expect_v3: bool):
    from Masterserver.app.canonical import canonical_json_bytes
    from Masterserver.app.session_crypto import verify_signature
    from Masterserver.app.trust import parse_signed_manifest

    manifest_v2 = _json(base_url + "/v2/manifest")
    valid, payload_v2 = parse_signed_manifest(manifest_v2, pin)
    if not valid or not isinstance(payload_v2, dict):
        raise RuntimeError("V2 manifest signature or configured signing-key pin is invalid")
    advertised = "particle-session/3" in payload_v2.get("protocols", [])
    if advertised is not expect_v3:
        raise RuntimeError("signed V2 manifest V3 advertisement does not match the cutover choice")
    state_channel_advertised = "particle-state-channel/1" in payload_v2.get("protocols", [])
    if state_channel_advertised is not expect_v3:
        raise RuntimeError("signed V2 manifest State Channel advertisement does not match the cutover choice")
    manifest_v3 = None
    if expect_v3:
        manifest_v3 = _json(base_url + "/v3/manifest")
        payload_v3 = manifest_v3.get("payload")
        try:
            public_raw = bytes.fromhex(payload_v3["signingPublicKeyHex"])
            signature = bytes.fromhex(manifest_v3["signatureHex"])
        except (KeyError, TypeError, ValueError) as exc:
            raise RuntimeError("V3 manifest key or signature encoding is invalid") from exc
        capabilities = payload_v3.get("capabilities") if isinstance(payload_v3, dict) else None
        key_id = hashlib.sha256(public_raw).hexdigest()
        if (
            set(manifest_v3) != {"payload", "keyId", "signatureHex"}
            or payload_v3.get("format") != "particle-node-manifest/3"
            or key_id != pin
            or manifest_v3.get("keyId") != pin
            or payload_v3.get("signingKeyId") != pin
            or not isinstance(capabilities, dict)
            or capabilities.get("stateless") is not True
            or capabilities.get("persistentRealmState") is not False
            or capabilities.get("stateChannelsSse") is not True
            or capabilities.get("downgradePolicy") != "fail-closed-after-v3-advertisement"
            or "particle-state-channel/1" not in payload_v3.get("protocols", [])
            or not verify_signature(public_raw, canonical_json_bytes(payload_v3), signature)
        ):
            raise RuntimeError("V3 manifest signature, pin, or format is invalid")
    else:
        status, _ = _request(base_url + "/v3/manifest")
        if status != 404:
            raise RuntimeError("V3 manifest must return 404 while V3 advertisement is disabled")
    return manifest_v2, manifest_v3


def _advertised_endpoints(manifest_v2: dict, expect_v3: bool) -> dict[str, str]:
    payload = manifest_v2.get("payload")
    endpoints = payload.get("endpoints") if isinstance(payload, dict) else None
    required = {"http", "websocketV1", "websocketV2"}
    if expect_v3:
        required.update({"websocketV3", "stateChannelSseV1", "stateChannelLeaseV3"})
    if not isinstance(endpoints, dict) or not required.issubset(endpoints):
        raise RuntimeError("signed manifest is missing public acceptance endpoints")
    selected = {name: endpoints[name] for name in required}
    for name, value in selected.items():
        if not isinstance(value, str):
            raise RuntimeError(f"signed endpoint {name} is not a string")
        parsed = urlsplit(value)
        http_endpoint = name in {"http", "stateChannelSseV1", "stateChannelLeaseV3"}
        expected_schemes = {"https"} if http_endpoint else {"wss"}
        if parsed.hostname in {"127.0.0.1", "::1", "localhost"}:
            expected_schemes |= {"http"} if http_endpoint else {"ws"}
        if (
            parsed.scheme not in expected_schemes
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError(f"signed endpoint {name} has an unsafe scheme or embedded credentials")
    if expect_v3:
        if not urlsplit(selected["stateChannelSseV1"]).path.endswith("/_api/state-channels/v1"):
            raise RuntimeError("signed State Channel SSE endpoint has an unexpected path")
        if not urlsplit(selected["stateChannelLeaseV3"]).path.endswith("/v3/state-channels/lease"):
            raise RuntimeError("signed State Channel lease endpoint has an unexpected path")
    return selected


def _state_channel_contract_smoke(endpoints: dict[str, str]) -> None:
    lease_status, _ = _request(endpoints["stateChannelLeaseV3"], body={})
    if lease_status != 400:
        raise RuntimeError(f"State Channel lease boundary returned {lease_status}, expected 400")
    snapshot_url = endpoints["stateChannelSseV1"].rstrip("/") + "/release-smoke/snapshot"
    snapshot_status, _ = _request(snapshot_url)
    if snapshot_status != 401:
        raise RuntimeError(f"State Channel SSE authorization boundary returned {snapshot_status}, expected 401")


def _cloudflare_turn_url(value: str) -> tuple[str, str, int, str]:
    scheme, separator, remainder = value.partition(":")
    if not separator:
        raise RuntimeError("Cloudflare TURN URL is missing a scheme")
    authority, _, query = remainder.partition("?")
    if "@" in authority or authority.count(":") != 1:
        raise RuntimeError("Cloudflare TURN URL contains unsafe authority data")
    host, port_text = authority.rsplit(":", 1)
    parameters = parse_qs(query, strict_parsing=True)
    transports = parameters.get("transport", [])
    if not port_text.isdigit() or len(transports) != 1:
        raise RuntimeError("Cloudflare TURN URL has an invalid port or transport")
    return scheme, host, int(port_text), transports[0]


def _turn_smoke(base_url: str) -> str:
    _, public_raw = _new_identity()
    admission = _json(base_url + "/v2/admission", body={
        "publicKeyHex": public_raw.hex(),
        "nonce": secrets.token_hex(16),
        "protocol": "particle-session/2",
    })
    return _turn_mode(_json(base_url + "/v2/turn", body={
        "grant": admission.get("grant"),
        "publicKeyHex": public_raw.hex(),
    }))


def _v3_turn_smoke(base_url: str, manifest_v3: dict) -> str:
    """The connectivity mode /v3/turn gives a fresh V3 grant; it must name the same mode as /v2/turn."""
    from Masterserver.app.canonical import canonical_json_bytes

    payload = manifest_v3.get("payload")
    endpoints = payload.get("endpoints") if isinstance(payload, dict) else None
    advertised = endpoints.get("turnV3") if isinstance(endpoints, dict) else None
    if not isinstance(advertised, str) or not urlsplit(advertised).path.endswith("/v3/turn"):
        raise RuntimeError("signed V3 manifest does not advertise /v3/turn")
    _, public_raw = _new_identity()
    admission = _json(base_url + "/v3/admission", body={
        "publicKeyHex": public_raw.hex(),
        "nonce": secrets.token_hex(16),
        "protocol": "particle-session/3",
        "capabilities": ["opaque-rendezvous"],
        "manifestHash": hashlib.sha256(canonical_json_bytes(manifest_v3)).hexdigest(),
    })
    return _turn_mode(_json(base_url + "/v3/turn", body={
        "grant": admission.get("grant"),
        "publicKeyHex": public_raw.hex(),
    }))


def _turn_mode(credentials: dict) -> str:
    from Masterserver.app.turn import valid_ice_servers

    if credentials.get("mode") == "direct":
        servers = credentials.get("iceServers")
        if (
            credentials.get("relayAvailable") is not False
            or not isinstance(servers, list)
            or len(servers) != 1
            or not isinstance(servers[0], dict)
            or set(servers[0]) != {"urls"}
        ):
            raise RuntimeError("direct mode returned an invalid STUN-only contract")
        urls = servers[0].get("urls")
        if not isinstance(urls, list) or set(urls) != {
            "stun:stun.cloudflare.com:3478",
            "stun:stun.l.google.com:19302",
        }:
            raise RuntimeError("direct mode returned an unexpected STUN allowlist")
        expires_at = credentials.get("expiresAt")
        if not isinstance(expires_at, int) or expires_at <= int(time.time()):
            raise RuntimeError("direct mode returned an expired STUN configuration")
        return "direct"
    if not valid_ice_servers(credentials.get("iceServers")):
        raise RuntimeError("TURN endpoint returned invalid ICE server credentials")
    expires_at = credentials.get("expiresAt")
    if not isinstance(expires_at, int) or expires_at <= int(time.time()):
        raise RuntimeError("TURN endpoint returned expired credentials")
    urls = [
        url
        for server in credentials["iceServers"]
        for url in (server["urls"] if isinstance(server["urls"], list) else [server["urls"]])
    ]
    cloudflare_urls = [url for url in urls if "turn.cloudflare.com" in url]
    if not cloudflare_urls:
        return "legacy"
    if len(cloudflare_urls) != len(urls):
        raise RuntimeError("Cloudflare TURN issuance mixed managed and legacy provider URLs")
    allowed = {
        ("turn", "turn.cloudflare.com", 3478, "udp"),
        ("turn", "turn.cloudflare.com", 443, "udp"),
        ("turn", "turn.cloudflare.com", 3478, "tcp"),
        ("turn", "turn.cloudflare.com", 80, "tcp"),
        ("turns", "turn.cloudflare.com", 5349, "tcp"),
        ("turns", "turn.cloudflare.com", 443, "tcp"),
    }
    observed = {_cloudflare_turn_url(url) for url in cloudflare_urls}
    if any(candidate[2] == 53 for candidate in observed):
        raise RuntimeError("Cloudflare TURN issuance retained a browser-blocked port 53 URL")
    if not observed.issubset(allowed):
        raise RuntimeError("Cloudflare TURN issuance returned a URL outside the safe allowlist")
    if (
        ("turn", "turn.cloudflare.com", 3478, "udp") not in observed
        or ("turns", "turn.cloudflare.com", 443, "tcp") not in observed
    ):
        raise RuntimeError("Cloudflare TURN issuance omitted required UDP 3478 or TLS 443 coverage")
    return "cloudflare"


def _atlas_smoke(base_url: str, manifest_v3: dict) -> None:
    from Masterserver.app.canonical import canonical_json_bytes
    from Masterserver.app.v3_atlas import ATLAS_FORMAT

    private_key, public_raw = _new_identity()
    admission = _json(base_url + "/v3/admission", body={
        "publicKeyHex": public_raw.hex(),
        "nonce": secrets.token_hex(16),
        "protocol": "particle-session/3",
        "capabilities": ["atlas-publish", "atlas-query"],
        "manifestHash": hashlib.sha256(canonical_json_bytes(manifest_v3)).hexdigest(),
    })
    if set(admission.get("capabilities", ())) != {"atlas-publish", "atlas-query"}:
        raise RuntimeError("V3 admission did not grant the requested bounded Atlas capabilities")
    now = int(time.time())
    scope_tag = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
    body = {
        "format": ATLAS_FORMAT,
        "scopeTag": scope_tag,
        "issuedAt": now,
        "expiresAt": now + 30,
        "issuerKeyId": hashlib.sha256(public_raw).hexdigest(),
        "issuerPublicKeyHex": public_raw.hex(),
        "ciphertextHex": secrets.token_hex(32),
    }
    signed = {**body, "advertisementId": hashlib.sha256(canonical_json_bytes(body)).hexdigest()}
    record = {**signed, "signatureHex": _sign(private_key, canonical_json_bytes(signed))}
    accepted = _json(base_url + "/v3/atlas", body={
        "grant": admission["grant"],
        "publicKeyHex": public_raw.hex(),
        "advertisement": record,
    })
    if accepted.get("accepted") is not True:
        raise RuntimeError("V3 Atlas did not accept a valid signed ephemeral record")
    queried = _json(base_url + "/v3/atlas/query", body={
        "grant": admission["grant"],
        "publicKeyHex": public_raw.hex(),
        "scopeTag": scope_tag,
    })
    if not any(item.get("advertisementId") == record["advertisementId"] for item in queried.get("records", ())):
        raise RuntimeError("V3 Atlas query did not return the published ephemeral record")


def _mesh_smoke(
    python: Path,
    mesh_test: Path,
    protocol: str,
    base_url: str,
    ws_url: str,
    pin: str,
    duration: float,
    environment: dict[str, str],
) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"particle-{protocol}-smoke-") as temporary:
        evidence = Path(temporary) / "evidence.json"
        command = [
            str(python), str(mesh_test),
            "--protocol", protocol,
            "--url", ws_url,
            "--http-url", base_url,
            "--project-id", f"realm-network-v3-smoke-{secrets.token_hex(8)}",
            "--clients", "2",
            "--duration", str(duration),
            "--signal-rate", "1",
            "--disconnect-every", str(max(2.0, duration / 2.0)),
            "--json-out", str(evidence),
            "--quiet",
        ]
        if protocol in {"v2", "v3"}:
            command.extend(("--server-key-pin", pin))
        completed = run_bounded(command, cwd=mesh_test.parents[2], timeout=duration + 45, env=environment)
        if completed.returncode != 0 or not evidence.is_file():
            output = (completed.stdout + completed.stderr)[-4096:]
            raise RuntimeError(f"{protocol} two-client smoke failed: {output}")
        with evidence.open("rb") as source:
            raw = source.read(1_048_577)
        if len(raw) > 1_048_576:
            raise RuntimeError(f"{protocol} smoke evidence exceeded its 1 MiB bound")
        value = json.loads(raw)
        reconnects = value.get("reconnects") if isinstance(value, dict) else None
        if (
            value.get("verdict", {}).get("pass") is not True
            or value.get("clientCount") != 2
            or not isinstance(reconnects, dict)
            or reconnects.get("attempted", 0) < 2
            or reconnects.get("succeeded") != reconnects.get("attempted")
        ):
            raise RuntimeError(f"{protocol} smoke evidence failed two-client or reconnect assertions")
        return value


def _fail_closed_probe(
    python: Path,
    mesh_test: Path,
    base_url: str,
    ws_url: str,
    environment: dict[str, str],
) -> None:
    completed = run_bounded(
        [
            str(python), str(mesh_test), "--protocol", "auto", "--url", ws_url,
            "--http-url", base_url, "--server-key-pin", "0" * 64,
            "--clients", "1", "--duration", "1", "--quiet",
        ],
        cwd=mesh_test.parents[2],
        timeout=20,
        env=environment,
    )
    if completed.returncode != 1 or "downgrade forbidden" not in (completed.stdout + completed.stderr):
        raise RuntimeError("invalid advertised V3/V2 trust pin did not fail closed")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Realm Network V3 post-deployment smoke suite")
    parser.add_argument("--bundle-root", type=Path, required=True)
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--signing-key-file", type=Path, default=Path("/etc/particle-masterserver/node-signing-key.pem"))
    parser.add_argument("--expect-v3", choices=("true", "false"), required=True)
    parser.add_argument("--expect-atlas", choices=("true", "false"), required=True)
    parser.add_argument("--expect-turn-mode", choices=("disabled", "direct", "auto", "coturn", "cloudflare", "legacy"), required=True)
    parser.add_argument("--metrics-token", default="")
    parser.add_argument("--duration", type=float, default=8.0)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    if not math.isfinite(args.duration) or not 6 <= args.duration <= 120:
        parser.error("--duration must be 6..120 seconds to exercise bounded reconnects")
    bundle_root = args.bundle_root.resolve(strict=True)
    if str(bundle_root) not in sys.path:
        sys.path.insert(0, str(bundle_root))
    mesh_test = bundle_root / "tests" / "network" / "mesh_test.py"
    if not mesh_test.is_file():
        parser.error("bundle does not contain tests/network/mesh_test.py")
    expect_v3 = args.expect_v3 == "true"
    expect_atlas = args.expect_atlas == "true"
    if expect_atlas and not expect_v3:
        parser.error("Atlas cannot be expected while V3 is disabled")
    try:
        pin = _derive_pin(args.signing_key_file)
        health_status, _ = _request(args.base_url.rstrip("/") + "/healthz")
        ready_status, _ = _request(args.base_url.rstrip("/") + "/readyz")
        if health_status != 204 or ready_status != 204:
            raise RuntimeError(f"health/readiness failed: health={health_status}, ready={ready_status}")
        base_url = args.base_url.rstrip("/")
        status = _json(base_url + "/status")
        if status.get("ready") is not True or status.get("v3Advertised") is not expect_v3:
            raise RuntimeError("status readiness or V3 advertisement does not match the cutover")
        expected_status_turn_mode = "direct" if args.expect_turn_mode in {"disabled", "direct"} else "relay"
        if args.expect_turn_mode != "auto" and status.get("turnMode") != expected_status_turn_mode:
            raise RuntimeError("status connectivity mode does not match the cutover")
        manifest_v2, manifest_v3 = _verify_manifests(base_url, pin, expect_v3)
        endpoints = _advertised_endpoints(manifest_v2, expect_v3)
        if expect_v3:
            _state_channel_contract_smoke(endpoints)
        metrics_status, metrics = _request(base_url + "/metrics", token=args.metrics_token)
        if metrics_status != 200 or b"particle_" not in metrics:
            raise RuntimeError("protected/loopback Prometheus metrics smoke failed")
        observed_turn_mode = _turn_smoke(base_url)
        expected_observed_mode = {"disabled": "direct", "coturn": "legacy"}.get(args.expect_turn_mode, args.expect_turn_mode)
        if args.expect_turn_mode != "auto" and observed_turn_mode != expected_observed_mode:
            raise RuntimeError(
                f"connectivity mode mismatch: expected {expected_observed_mode}, observed {observed_turn_mode}"
            )
        if expect_v3:
            assert manifest_v3 is not None
            v3_turn_mode = _v3_turn_smoke(base_url, manifest_v3)
            if v3_turn_mode != observed_turn_mode:
                raise RuntimeError(f"/v3/turn issued {v3_turn_mode} connectivity where /v2/turn issued {observed_turn_mode}")
        relay_available = observed_turn_mode != "direct"
        turn_provider = observed_turn_mode if relay_available else None
        if expect_atlas:
            assert manifest_v3 is not None
            _atlas_smoke(base_url, manifest_v3)
        environment = dict(__import__("os").environ)
        environment["PYTHONPATH"] = str(bundle_root)
        evidence = {}
        for protocol in ("v1", "v2") + (("v3",) if expect_v3 else ()):
            endpoint_name = {"v1": "websocketV1", "v2": "websocketV2", "v3": "websocketV3"}[protocol]
            evidence[protocol] = _mesh_smoke(
                Path(sys.executable), mesh_test, protocol, endpoints["http"], endpoints[endpoint_name],
                pin, args.duration, environment,
            )
        if expect_v3:
            _fail_closed_probe(
                Path(sys.executable), mesh_test, endpoints["http"], endpoints["websocketV3"], environment,
            )
        receipt = {
            "format": "realm-network-v3-post-cutover-smoke/2",
            "createdAt": int(time.time()),
            "result": "pass",
            "v3Advertised": expect_v3,
            "atlasEnabled": expect_atlas,
            "turnMode": "relay" if relay_available else "direct",
            "relayAvailable": relay_available,
            "turnProvider": turn_provider,
            "checks": [
                "health", "readiness", "public-edge", "v1-two-client", "v2-two-client", "reconnect",
                "signed-manifest-pin", "metrics",
                *( ["turn-issuance"] if relay_available else ["direct-stun-only"] ),
                *( ["cloudflare-turn-safe-urls"] if turn_provider == "cloudflare" else [] ),
                *( ["v3-two-client", "v3-fail-closed", "v3-turn"] if expect_v3 else ["v3-dark"] ),
                *( ["state-channel-sse-contract"] if expect_v3 else [] ),
                *( ["atlas-publish-query"] if expect_atlas else [] ),
            ],
            "manifestV2KeyId": manifest_v2.get("keyId"),
            "evidenceVerdicts": {key: value["verdict"]["pass"] for key, value in evidence.items()},
            "credentialsRecorded": False,
        }
        if args.receipt:
            if args.receipt.exists():
                raise RuntimeError("smoke receipt already exists; refusing to overwrite it")
            args.receipt.parent.mkdir(parents=True, exist_ok=True)
            args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        print(f"Realm Network V3 post-cutover smoke: FAIL: {exc}")
        return 1
    print("Realm Network V3 post-cutover smoke: PASS")
    connectivity_label = "direct/STUN-only" if not relay_available else f"TURN/{turn_provider}"
    print("Checks: V1, V2, signed pins, connectivity, metrics, reconnect, two-client" + (", V3 fail-closed, V3 TURN, State Channel SSE" if expect_v3 else ", V3 dark") + (", Atlas" if expect_atlas else ""))
    print(f"Connectivity mode: {connectivity_label}")
    if args.receipt:
        print(f"Receipt: {args.receipt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
