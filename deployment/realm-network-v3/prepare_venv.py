# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Prepare an accounted directory for CPython venv --copies without link aliases."""
from pathlib import Path
import sys


def prepare_venv_directory(value, *, require_fresh=False):
    path = Path(value).absolute()
    if path.resolve() != path or path.is_symlink():
        raise ValueError("Virtual environment path must not traverse a symbolic link")
    try:
        path.mkdir(parents=False, exist_ok=not require_fresh)
    except FileExistsError as error:
        if not require_fresh:
            raise
        raise ValueError("Fresh runtime staging requires an absent virtual environment directory") from error
    library_alias = path / "lib64"
    if library_alias.is_symlink() or library_alias.exists() and not library_alias.is_dir():
        raise ValueError("Existing virtual environment lib64 needs an explicit retention/migration review")
    # CPython only creates its compatibility lib64 -> lib link when this path
    # is absent. Its actual install/import scheme remains lib/pythonX.Y.
    library_alias.mkdir(exist_ok=True)
    return path


if __name__ == "__main__":
    arguments = sys.argv[1:]
    require_fresh = arguments[:1] == ["--require-fresh"]
    if require_fresh:
        arguments = arguments[1:]
    if len(arguments) != 1:
        raise SystemExit("usage: prepare_venv.py [--require-fresh] <owned-venv-directory>")
    prepare_venv_directory(arguments[0], require_fresh=require_fresh)
