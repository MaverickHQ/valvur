#!/usr/bin/env python3
"""Every test file is in exactly one suite (04, Requirement 5; D83i).

`tests/suites.toml` holds three lists, `product`, `pipeline` and `documents`, and
`tests/conftest.py` marks each test from them. This fails, naming the file, when a
`tests/test_*.py` is in no list or in two, when a list names a file that is not
there, and when one of the three lists is missing.

    python3 scripts/check_tests.py                # verify this repository
    python3 scripts/check_tests.py --root <dir>   # another tree with a tests/ folder

Exit 0, or 1 with one `file: reason` line for each fault.
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SUITES = ("product", "pipeline", "documents")


def faults(root: Path) -> list[str]:
    """What is wrong with `root`'s `tests/suites.toml`, one line each, in a fixed order."""
    tests = root / "tests"
    table = tests / "suites.toml"
    if not table.is_file():
        return ["tests/suites.toml: not there"]
    listed = tomllib.loads(table.read_text(encoding="utf-8"))
    found = [f"tests/suites.toml: no list named {suite}" for suite in SUITES
             if not isinstance(listed.get(suite), list)]
    suites_of: dict[str, list[str]] = {}
    for suite in SUITES:
        for name in listed.get(suite) or []:
            suites_of.setdefault(name, []).append(suite)
    on_disk = sorted(path.name for path in tests.glob("test_*.py"))
    for name in on_disk:
        suites = suites_of.get(name, [])
        if not suites:
            found.append(f"tests/{name}: in no suite")
        elif len(suites) > 1:
            found.append(f"tests/{name}: in two suites, {' and '.join(suites)}")
    for name in sorted(set(suites_of) - set(on_disk)):
        found.append(f"tests/{name}: listed in {suites_of[name][0]}, and not there")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--root", type=Path, default=REPO,
                        help="the tree whose tests/ folder is checked (this repository)")
    args = parser.parse_args(argv)
    found = faults(args.root)
    for line in found:
        print(line)
    if found:
        print(f"check_tests: {len(found)} fault(s) in tests/suites.toml", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
