"""A test that starts `valvur` as a program starts this tree's (04, Requirement 4.3).

The release runs the suite as `$VENV/bin/python -m pytest` with that folder off the
`PATH`, where a bare `valvur` was not found; and a developer's `PATH` may hold another
valvur than the tree's. `beside.py` gives the one beside the interpreter running the
test, whatever the `PATH` holds.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import beside

from valvur.version import __version__


def test_the_helper_gives_the_valvur_beside_the_interpreter(tmp_path):
    folder = Path(sys.executable).parent
    assert beside.valvur() == folder / "valvur"
    assert beside.valvur().is_file()

    # Another `valvur` earlier on the PATH, as a developer's machine may have.
    other = tmp_path / "bin"
    other.mkdir()
    (other / "valvur").write_text("#!/bin/sh\necho another valvur\n", encoding="utf-8")
    (other / "valvur").chmod(0o755)
    env = beside.first_on_path({"PATH": f"{other}:/usr/bin:/bin"})

    assert env["PATH"].split(":")[0] == str(folder)
    said = subprocess.run(["sh", "-c", "valvur --version"], env=env, capture_output=True,
                          text=True, check=True).stdout
    assert __version__ in said and "another" not in said


def test_a_path_that_does_not_hold_the_folder_still_finds_it():
    env = beside.first_on_path({"PATH": "/usr/bin:/bin"})
    said = subprocess.run(["sh", "-c", "command -v valvur"], env=env, capture_output=True,
                          text=True, check=True).stdout.strip()
    assert Path(said) == beside.valvur()


def test_the_test_that_runs_the_example_uses_the_helper():
    text = (Path(__file__).parent / "test_pipeline_example.py").read_text(encoding="utf-8")
    assert "beside.first_on_path(" in text
    assert "Path(sys.executable).parent" not in text
