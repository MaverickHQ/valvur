"""The files a tree holds, for the tests that read the repository (04, Requirement 4.1).

A test that walks `docs/`, `tests/` or `.github/` on the disk also reads what a developer
left there and git does not hold, and fails on that machine alone. `files` gives git's
list instead: what is tracked or added, and still on the disk. A tree that is not the
top of a repository, such as one a test built in a temporary folder, is read from the
disk, since everything in it is the test's own.
"""

from __future__ import annotations

import subprocess
from pathlib import Path


def _held(root: Path) -> list[str] | None:
    """The names git holds under `root`, or None when `root` is not a repository's top."""
    top = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True, check=False)
    if top.returncode != 0 or Path(top.stdout.strip()).resolve() != root.resolve():
        return None
    listed = subprocess.run(["git", "-C", str(root), "ls-files", "-z"],
                            capture_output=True, check=True)
    return [name for name in listed.stdout.decode("utf-8").split("\0") if name]


def files(root: Path, under: str = "") -> list[Path]:
    """Every file below `root`, or below its folder `under`, sorted by name: the ones
    git holds where `root` is a repository, every file on the disk where it is not."""
    held = _held(root)
    if held is None:
        return sorted(p for p in (root / under).rglob("*") if p.is_file())
    prefix = f"{under.rstrip('/')}/" if under else ""
    return [root / name for name in sorted(held)
            if name.startswith(prefix) and (root / name).is_file()]
