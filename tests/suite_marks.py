"""A test file's suite is a line in `suites.toml` beside it (04, D83i).

`conftest.py` takes the hook below, which gives every test the marker of its file's
suite, so `-m product`, `-m pipeline` or `-m documents` runs one suite and no other.
`scripts/check_tests.py` holds the file itself: every test file in exactly one list.
"""

from __future__ import annotations

import tomllib
from functools import cache
from pathlib import Path

import pytest

SUITES = ("product", "pipeline", "documents")


@cache
def _suites(folder: Path) -> dict[str, str]:
    """Each listed file's suite, from the `suites.toml` of one folder; a file listed
    twice keeps its first, and `check_tests.py` is what refuses it."""
    table = folder / "suites.toml"
    if not table.is_file():
        return {}
    listed = tomllib.loads(table.read_text(encoding="utf-8"))
    found: dict[str, str] = {}
    for suite in SUITES:
        for name in listed.get(suite, []):
            found.setdefault(name, suite)
    return found


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        suite = _suites(item.path.parent).get(item.path.name)
        if suite:
            item.add_marker(getattr(pytest.mark, suite))
