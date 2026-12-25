"""`scripts/same_findings.py`: a release and this tree report the same (04,
Requirement 8.3 and 8.7).

The script scans each Workspace of the acceptance set twice, once with the published
valvur and once with the tree's, and compares what the two wrote: every Fingerprint,
each Finding's tier and the Workspace's Status. The scans are the boundary. Here two
Results Folders written by the test stand in for them, so these tests hold what the
comparison reports and never what a scan finds.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import same_findings  # noqa: E402

BASE = [{"fingerprint": "aaaa", "rule": "CVE-2026-0001", "path": "uv.lock", "inventory": False},
        {"fingerprint": "bbbb", "rule": "py.sink", "path": "app.py", "inventory": True}]


def _write(out: Path, findings: list[dict], status: str = "findings",
           fetched: list[dict] | None = None) -> None:
    folder = out / ".security-scan"
    folder.mkdir(parents=True)
    (folder / "findings.json").write_text(json.dumps(
        {"schema": 1, "status": status, "fetched": fetched or [], "findings": findings}),
        encoding="utf-8")


def _set(tmp_path: Path, *names: str) -> Path:
    workspaces = tmp_path / "set"
    for name in names:
        (workspaces / name).mkdir(parents=True)
        (workspaces / name / "expected.toml").write_text("", encoding="utf-8")
    (workspaces / "a-clone-left-beside-them").mkdir(parents=True)
    return workspaces


def _sides(results: dict[str, dict[str, tuple]]):
    """Stands in for the two valvurs: each side writes what the test gave it."""
    def make(version: str, work: Path):
        def side(which: str):
            def scan(workspace: Path, out: Path) -> None:
                if (given := results[which].get(workspace.name)) is not None:
                    _write(out, *given)
            return scan
        return {"released": side("released"), "head": side("head")}
    return make


def _run(tmp_path, capsys, results, *names):
    code = same_findings.main(
        ["--released", "9.9.9", "--workspaces", str(_set(tmp_path, *names))],
        published=lambda version: None, sides=_sides(results))
    return code, capsys.readouterr().out.splitlines()


def test_two_identical_results_pass_with_a_line_for_each_workspace(tmp_path, capsys):
    both = {"01-one": (BASE,), "02-two": ([], "clean")}

    code, said = _run(tmp_path, capsys, {"released": both, "head": both}, "01-one", "02-two")

    assert code == 0
    assert said == [
        "same findings: 01-one: the same: 2 Fingerprints, 1 active, Status findings",
        "same findings: 02-two: the same: 0 Fingerprints, 0 active, Status clean",
        "same findings: 2 Workspaces, valvur 9.9.9 and this tree report the same",
    ]


def test_a_fingerprint_missing_from_one_side_is_reported(tmp_path, capsys):
    more = [*BASE, {"fingerprint": "cccc", "rule": "generic-api-key", "path": ".env",
                    "inventory": False}]

    code, said = _run(tmp_path, capsys,
                      {"released": {"01-one": (more,)}, "head": {"01-one": (BASE,)}}, "01-one")

    assert code == 1
    assert said == [
        "same findings: 01-one: DIFFERS",
        "  only valvur 9.9.9 reports cccc (generic-api-key in .env)",
        "same findings: 1 of 1 Workspaces differ between valvur 9.9.9 and this tree",
    ]

    code, said = _run(tmp_path / "other", capsys,
                      {"released": {"01-one": (BASE,)}, "head": {"01-one": (more,)}}, "01-one")
    assert code == 1 and said[1] == "  only this tree reports cccc (generic-api-key in .env)"


def test_a_tier_that_differs_is_reported(tmp_path, capsys):
    moved = [BASE[0], BASE[1] | {"inventory": False}]

    code, said = _run(tmp_path, capsys,
                      {"released": {"01-one": (BASE,)}, "head": {"01-one": (moved,)}}, "01-one")

    assert code == 1
    assert said[:2] == [
        "same findings: 01-one: DIFFERS",
        "  bbbb (py.sink in app.py) is inventory from valvur 9.9.9 and active from this tree",
    ]


def test_a_status_that_differs_is_reported(tmp_path, capsys):
    code, said = _run(tmp_path, capsys,
                      {"released": {"01-one": ([], "clean")},
                       "head": {"01-one": ([], "inconclusive")}}, "01-one")

    assert code == 1
    assert said[:2] == [
        "same findings: 01-one: DIFFERS",
        "  the Status is clean from valvur 9.9.9 and inconclusive from this tree",
    ]


def test_an_unpublished_release_ends_with_what_it_waits_for(tmp_path, capsys):
    called = []

    code = same_findings.main(
        ["--released", "9.9.9", "--workspaces", str(_set(tmp_path, "01-one"))],
        published=lambda version: f"valvur {version} is not on PyPI yet",
        sides=lambda version, work: called.append(version))

    assert code == 2 and called == []
    assert capsys.readouterr().out.splitlines() == [
        "same findings: waiting: valvur 9.9.9 is not on PyPI yet; nothing was compared"]


def test_a_side_that_wrote_no_result_is_a_difference_and_is_named(tmp_path, capsys):
    code, said = _run(tmp_path, capsys,
                      {"released": {}, "head": {"01-one": (BASE,)}}, "01-one")

    assert code == 1
    assert said[:2] == ["same findings: 01-one: DIFFERS",
                        "  valvur 9.9.9 wrote no result"]


def test_data_fetched_between_the_two_scans_voids_the_workspaces_comparison(tmp_path, capsys):
    fetched = [{"what": "database", "source": "mirror.example.test"}]

    code, said = _run(tmp_path, capsys,
                      {"released": {"01-one": (BASE,)},
                       "head": {"01-one": (BASE, "findings", fetched)}}, "01-one")

    assert code == 1
    assert said[:2] == [
        "same findings: 01-one: DIFFERS",
        "  this tree fetched database after valvur 9.9.9 scanned: the two read different data",
    ]


def test_an_empty_set_is_not_a_pass(tmp_path, capsys):
    code, said = _run(tmp_path, capsys, {"released": {}, "head": {}})

    assert code == 2
    assert said == [f"same findings: no Workspace with an expected.toml under {tmp_path / 'set'}"]
