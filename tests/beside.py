"""The `valvur` beside the interpreter running the tests (04, Requirement 4.3).

A test that starts `valvur` as a program, alone or inside a shell block it is checking,
must start this tree's. The folder that holds the interpreter holds its `valvur`, and
is not always on the `PATH`: the release runs the suite as `$VENV/bin/python -m pytest`.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from pathlib import Path


def valvur() -> Path:
    """The `valvur` installed with the interpreter running this test."""
    return Path(sys.executable).parent / "valvur"


def first_on_path(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """`env`, or this process's environment, with that folder first on its `PATH`, so a
    shell block that says `valvur` starts this tree's whatever else the `PATH` holds."""
    given = dict(os.environ if env is None else env)
    rest = given.get("PATH", "")
    given["PATH"] = str(valvur().parent) + (os.pathsep + rest if rest else "")
    return given
