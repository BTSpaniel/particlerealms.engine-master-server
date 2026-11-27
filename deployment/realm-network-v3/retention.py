# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Retain only owned disposable rollback and failure candidates; preserve legacy files."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import time

MARKER = ".particle-disposable.json"
FORMAT = "particle-disposable-deployment/1"


def owned_directory(root: Path, candidate: Path) -> None:
    if not root.is_absolute() or candidate.parent != root or candidate.is_symlink() or root.is_symlink():
        raise ValueError("retention path is not a direct owned backup directory")
    if root.resolve() != root or candidate.resolve() != candidate:
        raise ValueError("retention path has a linked ancestor")
    if not re.fullmatch(r"(?:rollback-forward-)?[0-9]{8}T[0-9]{6}Z(?:-[0-9]{8}T[0-9]{6}Z)?", candidate.name):
        raise ValueError("retention candidate name is invalid")
    if not candidate.is_dir():
        raise ValueError("retention candidate is not a directory")


def mark(root: Path, candidate: Path, state: str) -> None:
    owned_directory(root, candidate)
    target = candidate / MARKER
    if target.is_symlink():
        raise ValueError("retention ownership marker is linked")
    if target.exists() and json.loads(target.read_text()).get("format") != FORMAT:
        raise ValueError("refusing to replace another owner's retention marker")
    value = {"format": FORMAT, "state": state, "updated": time.time_ns()}
    temporary = candidate / (MARKER + ".next")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump(value, output, sort_keys=True)
    os.replace(temporary, target)


def prune(root: Path, current: Path) -> None:
    owned_directory(root, current)
    groups: dict[str, list[tuple[int, Path]]] = {"rollback": [], "failure": []}
    for candidate in root.iterdir():
        marker = candidate / MARKER
        if candidate == current or not marker.is_file() or marker.is_symlink():
            continue
        owned_directory(root, candidate)
        value = json.loads(marker.read_text())
        if value.get("format") != FORMAT:
            continue
        state = value.get("state")
        if state == "pending":
            state = "failure"
        if state in groups:
            groups[state].append((value["updated"], candidate))
    current_state = json.loads((current / MARKER).read_text())["state"]
    for state, entries in groups.items():
        keep = 0 if state == current_state else 1
        for _, candidate in sorted(entries, reverse=True)[keep:]:
            # Resolve every link first. rmtree never follows a link, but an
            # escaping link also signals an unexpected/foreign staged tree.
            for directory, children, files in os.walk(candidate, followlinks=False):
                for name in children + files:
                    path = Path(directory) / name
                    if path.is_symlink() and not path.resolve().is_relative_to(candidate):
                        raise ValueError("retention refused a link escape; no foreign files were removed")
            owned_directory(root, candidate)
            shutil.rmtree(candidate)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("mark", "prune"))
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--state", choices=("pending", "rollback", "failure"), default="pending")
    args = parser.parse_args()
    if args.operation == "mark":
        mark(args.root, args.candidate, args.state)
    else:
        prune(args.root, args.candidate)


if __name__ == "__main__":
    main()
