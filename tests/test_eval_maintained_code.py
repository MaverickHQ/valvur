"""R53.8, which closes R49.8 (D82g, D82h): the eighth track's target, on both lanes.

The track is precision on 48 maintained projects, where almost nothing is a
vulnerability. Under ADR-0033 it counts active Findings, and the rest are listed for
review. R49.8 aimed at 33 with at most 8 false; what was measured is 29.4 with 12, each
from a rule with one or two Findings on the corpus, and the owner accepted that for
1.7.0 (`tasks.md`, the owner's table: *the real-code target*). The baseline records the
counts beside the number, and the README cites them from there.
"""

from __future__ import annotations

import json
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BASELINE = REPO / "tests" / "eval" / "baseline.json"


def _lanes() -> list[tuple[str, dict]]:
    baseline = json.loads(BASELINE.read_text())
    return [("linux", baseline), ("mac", baseline["mac"])]


def test_the_eighth_track_is_at_what_the_owner_accepted_on_both_lanes():
    for lane, recorded in _lanes():
        assert recorded["tracks"]["real-code-precision"] >= 29.4, lane
        assert recorded["maintained"]["false"] <= 12, lane


def test_the_counts_beside_it_add_up():
    for lane, recorded in _lanes():
        counts = recorded["maintained"]

        assert set(counts) == {"projects", "active", "true", "false", "listed"}, lane
        assert counts["projects"] == 48, lane
        assert counts["active"] == counts["true"] + counts["false"], lane
        assert counts["listed"] > counts["active"], lane


def test_the_readme_states_what_the_track_counts_and_how_many_are_listed_for_review():
    """R49.8's sixth behaviour: the number alone would read as *29 in 100 are real*."""
    baseline = json.loads(BASELINE.read_text())
    counts, readme = baseline["maintained"], (REPO / "README.md").read_text(encoding="utf-8")
    words = " ".join(readme.split())

    assert (f"{counts['true']} of its {counts['active']} active findings are real, and "
            f"{counts['listed']} more are listed for review") in words
    for track, score in baseline["tracks"].items():
        assert any(row.startswith(f"| {track} |") and row.endswith(f"| {score} |")
                   for row in readme.splitlines()), track
