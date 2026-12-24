"""The files a tree holds, for the tests that read the repository (04, Requirement 4.1).

A test that walks `docs/`, `tests/` or `.github/` on the disk also reads what a developer
left there and git does not hold, and fails on that machine alone. `files` gives git's
list instead: what is tracked or added, and still on the disk. A tree outside any
repository, such as one a test built in a temporary folder, is read from the disk,
since everything in it is the test's own.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path


def _held(root: Path) -> list[str] | None:
    """The names git holds under `root`, relative to it, or None when `root` is in no
    repository."""
    inside = subprocess.run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
                            capture_output=True, text=True, check=False)
    if inside.returncode != 0 or inside.stdout.strip() != "true":
        return None
    listed = subprocess.run(["git", "-C", str(root), "ls-files", "-z"],
                            capture_output=True, check=True)
    return [name for name in listed.stdout.decode("utf-8").split("\0") if name]


def _matcher(pattern: str) -> re.Pattern[str]:
    """A glob as `Path.glob` reads it: `*` and `?` stay inside one name, and `**/` is
    any number of folders, none included."""
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif pattern[i] == "?":
            out, i = out + "[^/]", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out + r"\Z")


def files(root: Path, under: str = "", pattern: str = "**/*") -> list[Path]:
    """The files below `root`, or below its folder `under`, whose name from there matches
    `pattern`, sorted by name: the ones git holds where `root` is in a repository, every
    file on the disk where it is not. `files(REPO, "docs", "*.md")` is what
    `(REPO / "docs").glob("*.md")` gave, without what git does not hold."""
    held = _held(root)
    if held is None:
        held = [p.relative_to(root).as_posix() for p in (root / under).rglob("*")]
    prefix = f"{under.strip('/')}/" if under.strip("/") else ""
    wanted = _matcher(pattern)
    return [root / name for name in sorted(held)
            if name.startswith(prefix) and wanted.match(name[len(prefix):])
            and (root / name).is_file()]
