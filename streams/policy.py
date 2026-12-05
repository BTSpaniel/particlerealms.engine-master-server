# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
The relay's configuration: which hosts and ports it will connect to, and its limits.

The file ``PARTICLE_STREAM_RELAY_CONFIG_FILE`` names is one JSON object:

    {
      "enabled": true,
      "databasePath": "streams.sqlite",
      "requiredScope": "realm.connect",
      "allow": [ { "host": "dl-cdn.alpinelinux.org", "ports": [80, 443] } ],
      "limits": { "bytesPerDayPerPassport": 536870912 }
    }

``allow`` is exact host names. There are no patterns: a host that is not
written here is not reachable. ``databasePath`` resolves against the file's
folder. Every limit has a default; a limit that is given must be in range. An
unknown key is an error, so a misspelt limit cannot quietly leave the default
in force.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

MIB = 1024 * 1024

# name: (default, least, most)
LIMITS = {
    "bytesPerDayPerPassport": (512 * MIB, 1, 1024 * 1024 * MIB),
    "bytesPerDayPerAddress": (1024 * MIB, 1, 1024 * 1024 * MIB),
    "bytesPerDayGlobal": (8 * 1024 * MIB, 1, 1024 * 1024 * MIB),
    "bytesPerSecondPerPassport": (2 * MIB, 1024, 1024 * MIB),
    "opensPerMinutePerPassport": (120, 1, 100_000),
    "streamsPerSession": (16, 1, 256),
    "sessionsPerPassport": (2, 1, 64),
    "sessions": (16, 1, 1024),
    "connectSeconds": (10, 1, 120),
    "idleSeconds": (120, 5, 86_400),
}


class PolicyError(ValueError):
    """The configuration file is not usable."""


@dataclass(frozen=True)
class Policy:
    allow: dict = field(default_factory=dict)          # host -> frozenset of ports
    limits: dict = field(default_factory=dict)
    database_path: Path | None = None
    required_scope: str = "realm.connect"

    def allows(self, host: str, port: int) -> bool:
        return port in self.allow.get(host, ())

    def listed(self) -> list[dict]:
        """The allow-list as plain data, to tell a client what it may ask for."""
        return [{"host": host, "ports": sorted(ports)} for host, ports in sorted(self.allow.items())]


def _host(value) -> str:
    if type(value) is not str or not 0 < len(value) <= 253 or value != value.lower().rstrip("."):
        raise PolicyError("allow: a host is a lower-case name with no trailing dot")
    if any(not (char.isalnum() or char in "-.") for char in value) or value.startswith((".", "-")):
        raise PolicyError(f"allow: {value!r} is not a host name")
    return value


def parse_policy(value, folder: Path | None = None) -> Policy:
    """Check a configuration object and return the policy it describes."""
    if type(value) is not dict or value.get("enabled") is not True:
        raise PolicyError("the stream relay configuration must be an object with \"enabled\": true")
    unknown = set(value) - {"enabled", "databasePath", "requiredScope", "allow", "limits"}
    if unknown:
        raise PolicyError(f"unknown keys: {sorted(unknown)}")
    rows = value.get("allow")
    if type(rows) is not list or not 0 < len(rows) <= 256:
        raise PolicyError("allow must list between 1 and 256 hosts")
    allow = {}
    for row in rows:
        if type(row) is not dict or set(row) != {"host", "ports"}:
            raise PolicyError("allow: each entry is {\"host\", \"ports\"}")
        ports = row["ports"]
        if type(ports) is not list or not 0 < len(ports) <= 32 or any(type(port) is not int or not 0 < port < 65536 for port in ports):
            raise PolicyError("allow: ports is a list of 1 to 32 port numbers")
        host = _host(row["host"])
        if host in allow:
            raise PolicyError(f"allow: {host!r} is listed twice")
        allow[host] = frozenset(ports)
    given = value.get("limits", {})
    if type(given) is not dict or set(given) - set(LIMITS):
        raise PolicyError(f"limits: unknown keys {sorted(set(given) - set(LIMITS)) if type(given) is dict else given!r}")
    limits = {}
    for name, (default, least, most) in LIMITS.items():
        number = given.get(name, default)
        if type(number) is not int or not least <= number <= most:
            raise PolicyError(f"limits.{name} must be a whole number from {least} to {most}")
        limits[name] = number
    scope = value.get("requiredScope", "realm.connect")
    if type(scope) is not str or not 0 < len(scope) <= 64:
        raise PolicyError("requiredScope must be a short string")
    database = value.get("databasePath")
    if database is not None and (type(database) is not str or not database):
        raise PolicyError("databasePath must be a path")
    path = None if database is None else (Path(database) if Path(database).is_absolute() or folder is None else folder / database)
    return Policy(allow=allow, limits=limits, database_path=path, required_scope=scope)


def load_policy(file: str) -> Policy:
    """Read the configuration file. Relative paths in it resolve against its folder."""
    path = Path(file)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PolicyError("PARTICLE_STREAM_RELAY_CONFIG_FILE must name a readable JSON file") from error
    policy = parse_policy(value, path.resolve().parent)
    if policy.database_path is None:
        raise PolicyError("databasePath is required: the daily limits are kept there")
    return policy
