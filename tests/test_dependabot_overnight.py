"""Dependabot opens its updates at one hour of the night, in UTC.

An update that passes every required check merges itself (R28.2), and that moves `main`.
With no hour named, Dependabot picks one at random for the file, so `main` could move
under a branch in the working day: the branch then no longer stands on `main`, its pull
request's run tested another tree than the one that would land, and the run on `main`
after the landing repeats everything. Each ecosystem names the same hour, and keeps the
week's cooldown it had.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEPENDABOT = REPO / ".github" / "dependabot.yml"

#: The night, in UTC: after the last landing of a day and before the first of the next.
NIGHT = range(0, 5)


def _entries() -> list[str]:
    """Each update entry's text: no YAML parser is among the dependencies."""
    body = DEPENDABOT.read_text(encoding="utf-8").split("\nupdates:\n", 1)[1]
    return [entry for entry in re.split(r"(?m)^  - (?=package-ecosystem:)", body)
            if entry.startswith("package-ecosystem:")]


def _schedule(entry: str) -> dict[str, str]:
    block = re.search(r"(?m)^    schedule:\n((?:      .+\n)+)", entry)
    assert block, entry.splitlines()[0]
    return {key: value.strip().strip('"') for key, value in
            (line.strip().split(": ", 1) for line in block[1].splitlines()
             if not line.lstrip().startswith("#"))}


def test_every_ecosystem_opens_its_updates_at_one_hour_of_the_night():
    entries = _entries()
    assert len(entries) == 5, [entry.splitlines()[0] for entry in entries]

    times = [_schedule(entry).get("time") for entry in entries]
    assert all(times), f"no hour named: {times}"
    assert len(set(times)) == 1, times
    hour, minute = times[0].split(":")
    assert int(hour) in NIGHT and 0 <= int(minute) < 60, times


def test_the_hour_is_read_as_utc():
    """Dependabot reads `time` as UTC unless a `timezone` says otherwise (its options
    reference, read 2026-12-26), so none is named."""
    for entry in _entries():
        assert "timezone" not in _schedule(entry), entry.splitlines()[0]


def test_the_cooldowns_stay():
    for entry in _entries():
        assert re.search(r"(?m)^    cooldown:\n      default-days: 7$", entry), \
            entry.splitlines()[0]
        assert _schedule(entry)["interval"] == "weekly", entry.splitlines()[0]
