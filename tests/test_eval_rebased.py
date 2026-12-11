"""R29.6 (D65a), R41.3 (D80b) and R53.8 (D82g): re-basings, never recorded as a fall or a rise.

The baseline is a ratchet: a track is only ever raised. When the corpus widened from 13
projects to 48, track 8 measured a different thing, so its baseline is re-recorded at
what the wider corpus measures, on both lanes, with the old number and the new beside
the reason. A re-basing is the one way a baseline goes down, and it says so. A track
added re-bases the Score the same way: its mean before beside its mean after. Each
entry starts from the number the one before it left, so the chain reads without git.
"""

from __future__ import annotations

import json
from pathlib import Path

BASELINE = Path(__file__).resolve().parent / "eval" / "baseline.json"


def _baseline() -> dict:
    return json.loads(BASELINE.read_text())


def test_track_8_is_rebased_on_the_wider_corpus_with_both_numbers_on_both_lanes():
    baseline = _baseline()
    entry = next((e for e in baseline.get("rebased", []) if e["at"] == "R29.6"), None)

    assert entry, "no re-basing recorded for R29.6"
    assert entry["corpus"] == [13, 48] and entry["why"]
    assert entry["tracks"] == {"real-code-precision": {"linux": [5.9, 2.3], "mac": [5.9, 2.3]}}


def test_each_lanes_score_is_the_mean_of_its_tracks():
    baseline = _baseline()
    for lane in (baseline, baseline["mac"]):
        tracks = lane["tracks"].values()
        assert lane["score"] == round(sum(tracks) / len(tracks), 1)


def test_track_9_is_added_and_the_score_re_based_with_both_numbers_on_both_lanes():
    """R41.3 (D80b): a ninth track changes what the Score is a mean of, so the Score is
    re-based, not raised: its value over eight tracks beside its value over nine, on
    each lane, and track 9 recorded as new."""
    baseline = _baseline()
    entry = next((e for e in baseline.get("rebased", []) if e["at"] == "R41.3"), None)

    assert entry, "no re-basing recorded for R41.3"
    assert entry["why"]
    for lane, tracks in (("linux", baseline["tracks"]), ("mac", baseline["mac"]["tracks"])):
        before, after = entry["tracks"]["llm-output"][lane]
        assert before is None and after == tracks["llm-output"], lane
        assert entry["score"][lane] == [73.4, 74.1], lane


def test_the_rule_tiers_re_base_three_tracks_and_the_score_with_both_numbers_on_both_lanes():
    """R53.8, which closes R49.8 (D82g). Under ADR-0033 a rule under the bar on maintained
    code is inventory, so tracks 1, 2 and 8 measure the rules that stay active: a different
    set of rules, and on track 8 a different set of Findings. Each is re-based at what both
    lanes measured, beside the number it had, and the Score with them."""
    baseline = _baseline()
    entry = next((e for e in baseline.get("rebased", []) if e["at"] == "R53.8"), None)

    assert entry, "no re-basing recorded for R53.8"
    assert "ADR-0033" in entry["why"]
    assert entry["tracks"] == {
        "sast-python": {"linux": [40.9, 39.1], "mac": [40.9, 39.1]},
        "sast-js": {"linux": [55.0, 54.2], "mac": [55.0, 54.2]},
        "real-code-precision": {"linux": [2.3, 29.4], "mac": [2.3, 29.4]},
    }
    assert entry["score"] == {"linux": [74.1, 76.8], "mac": [74.1, 76.8]}
    for lane, recorded in (("linux", baseline), ("mac", baseline["mac"])):
        for track, numbers in entry["tracks"].items():
            assert recorded["tracks"][track] == numbers[lane][1], (lane, track)
        assert recorded["score"] == entry["score"][lane][1], lane


def test_a_re_basing_starts_from_the_number_the_one_before_it_left():
    baseline = _baseline()
    left: dict[tuple[str, str], float] = {}
    for entry in baseline["rebased"]:
        for track, lanes in entry["tracks"].items():
            for lane, (before, after) in lanes.items():
                if (track, lane) in left:
                    assert before == left[track, lane], (entry["at"], track, lane)
                left[track, lane] = after
    for (track, lane), after in left.items():
        recorded = baseline if lane == "linux" else baseline["mac"]
        assert recorded["tracks"][track] == after, (track, lane)
