# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""Apply only the additive V3 variables to a copied systemd env file."""

from __future__ import annotations

import argparse
import re
import urllib.parse
from pathlib import Path


KEY_PATTERN = re.compile(r"[A-Z][A-Z0-9_]*\Z")
DELTA_PATH = Path(__file__).resolve().parent / "config" / "realm-network-v3.env.delta"
BOUND_KEYS = {
    "PARTICLE_CLOUDFLARE_TURN_TIMEOUT_SECONDS",
    "PARTICLE_V3_MAX_ATLAS_RECORDS",
    "PARTICLE_V3_MAX_ATLAS_RECORDS_PER_SCOPE",
    "PARTICLE_V3_MAX_ATLAS_RECORDS_PER_ISSUER_PER_SCOPE",
    "PARTICLE_V3_MAX_ATLAS_PAYLOAD_BYTES",
    "PARTICLE_V3_ATLAS_MAX_TTL_SECONDS",
    "PARTICLE_V3_ATLAS_RATE_BURST",
    "PARTICLE_V3_ATLAS_RATE_PER_SECOND",
}

TURN_MODES = frozenset({"disabled", "direct", "auto", "coturn", "cloudflare", "legacy"})


def _boolean(value: str) -> str:
    lowered = value.lower()
    if lowered not in {"true", "false"}:
        raise ValueError("boolean values must be exactly true or false")
    return lowered


def _turn_mode(value: str) -> str:
    lowered = value.lower()
    if lowered not in TURN_MODES:
        raise ValueError("TURN mode must be disabled, direct, auto, coturn, cloudflare, or legacy")
    return lowered


def _validate_ws_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    if (
        parsed.scheme != "wss"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path != "/v3/ws"
    ):
        raise ValueError("public V3 URL must be wss://hostname[:port]/v3/ws without credentials, query, or fragment")
    return value


def _parse(lines: list[str]) -> tuple[dict[str, str], dict[str, int]]:
    values: dict[str, str] = {}
    positions: dict[str, int] = {}
    for index, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in raw:
            raise ValueError(f"invalid environment line {index + 1}")
        key, value = raw.split("=", 1)
        key = key.strip()
        if not KEY_PATTERN.fullmatch(key) or key in values:
            raise ValueError(f"invalid or duplicate environment key on line {index + 1}")
        values[key] = value.rstrip("\r\n")
        positions[key] = index
    return values, positions


def _bounded_defaults() -> dict[str, str]:
    values, _ = _parse(DELTA_PATH.read_text(encoding="utf-8").splitlines(keepends=True))
    if not BOUND_KEYS.issubset(values):
        raise ValueError("the frozen V3 environment delta is incomplete")
    return {key: values[key] for key in sorted(BOUND_KEYS)}


def _load_environment_copy(
    source: Path,
    destination: Path,
) -> tuple[list[str], dict[str, str], dict[str, int]]:
    if source.resolve() == destination.resolve():
        raise ValueError("source and destination must differ; in-place env edits are forbidden")
    if destination.exists():
        raise FileExistsError(f"destination already exists: {destination}")
    with source.open("r", encoding="utf-8", newline="") as handle:
        lines = handle.read().splitlines(keepends=True)
    values, positions = _parse(lines)
    return lines, values, positions


def _write_updates(
    destination: Path,
    lines: list[str],
    positions: dict[str, int],
    updates: dict[str, str],
) -> None:
    for key, value in updates.items():
        if key in positions:
            current = lines[positions[key]]
            ending = "\r\n" if current.endswith("\r\n") else ("\n" if current.endswith("\n") else "")
            lines[positions[key]] = f"{key}={value}{ending}"
        else:
            separator = "" if not lines or lines[-1].endswith(("\n", "\r")) else "\n"
            lines.append(f"{separator}{key}={value}\n")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8", newline="") as handle:
        handle.write("".join(lines))


def apply_delta(
    source: Path,
    destination: Path,
    *,
    public_v3_ws_url: str | None,
    advertise_v3: str,
    atlas_enabled: str,
    atlas_mesh_enabled: str,
    turn_mode: str,
) -> None:
    lines, values, positions = _load_environment_copy(source, destination)
    existing_url = values.get("PARTICLE_PUBLIC_V3_WS_URL")
    selected_url = _validate_ws_url(public_v3_ws_url or existing_url) if (public_v3_ws_url or existing_url) else None
    selected_turn_mode = _turn_mode(turn_mode)
    updates = {
        **_bounded_defaults(),
        "PARTICLE_ADVERTISE_V3": _boolean(advertise_v3),
        "PARTICLE_TURN_DISABLED": values.get("PARTICLE_TURN_DISABLED", "false") if selected_turn_mode == "auto" else ("true" if selected_turn_mode in {"disabled", "direct"} else "false"),
        "PARTICLE_TURN_PROVIDER": {"disabled": "direct", "legacy": "auto"}.get(selected_turn_mode, selected_turn_mode),
        "PARTICLE_V3_ATLAS_ENABLED": _boolean(atlas_enabled),
        "PARTICLE_V3_ATLAS_MESH_ENABLED": _boolean(atlas_mesh_enabled),
    }
    if selected_turn_mode in {"disabled", "direct"}:
        updates["PARTICLE_READINESS_REQUIRE_TURN"] = "false"
    if selected_url is not None:
        updates["PARTICLE_PUBLIC_V3_WS_URL"] = selected_url
    if updates["PARTICLE_ADVERTISE_V3"] == "true" and selected_url is None:
        raise ValueError("advertised V3 requires --public-v3-ws-url or an existing PARTICLE_PUBLIC_V3_WS_URL")
    if updates["PARTICLE_V3_ATLAS_MESH_ENABLED"] == "true" and updates["PARTICLE_V3_ATLAS_ENABLED"] != "true":
        raise ValueError("Atlas mesh propagation requires Atlas to be enabled")
    if updates["PARTICLE_V3_ATLAS_MESH_ENABLED"] == "true" and values.get("PARTICLE_NODE_MESH_ENABLED") != "true":
        raise ValueError("Atlas mesh propagation requires existing PARTICLE_NODE_MESH_ENABLED=true")
    _write_updates(destination, lines, positions, updates)


def apply_v3_dark_rollback(source: Path, destination: Path) -> None:
    """Copy a backed-up environment while changing only V3 exposure flags."""

    lines, _, positions = _load_environment_copy(source, destination)
    _write_updates(
        destination,
        lines,
        positions,
        {
            "PARTICLE_ADVERTISE_V3": "false",
            "PARTICLE_V3_ATLAS_ENABLED": "false",
            "PARTICLE_V3_ATLAS_MESH_ENABLED": "false",
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a V3-updated copy of particle-masterserver.env")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--public-v3-ws-url")
    parser.add_argument("--advertise-v3")
    parser.add_argument("--atlas-enabled")
    parser.add_argument("--atlas-mesh-enabled")
    parser.add_argument("--turn-mode", choices=sorted(TURN_MODES))
    parser.add_argument("--rollback-v3-dark", action="store_true")
    args = parser.parse_args()
    try:
        if args.rollback_v3_dark:
            if any(value is not None for value in (
                args.public_v3_ws_url,
                args.advertise_v3,
                args.atlas_enabled,
                args.atlas_mesh_enabled,
                args.turn_mode,
            )):
                parser.error("--rollback-v3-dark cannot be combined with cutover options")
            apply_v3_dark_rollback(args.input, args.output)
        else:
            if args.advertise_v3 is None or args.turn_mode is None:
                parser.error("cutover requires --advertise-v3 and --turn-mode")
            apply_delta(
                args.input,
                args.output,
                public_v3_ws_url=args.public_v3_ws_url,
                advertise_v3=args.advertise_v3,
                atlas_enabled=args.atlas_enabled or "false",
                atlas_mesh_enabled=args.atlas_mesh_enabled or "false",
                turn_mode=args.turn_mode,
            )
    except (OSError, ValueError) as exc:
        print(f"Environment delta: FAIL: {exc}")
        return 1
    print(f"Environment delta: PASS ({args.output})")
    print("Existing V1/V2 values and external secrets were preserved without being displayed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
