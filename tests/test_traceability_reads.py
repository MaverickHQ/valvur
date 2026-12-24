"""R24.5: the archive is a record (D55f, amending D43).

The traceability check read 16,500 lines of `docs/history` to find citations, so a
closed phase's notes counted as citing a requirement the code had stopped citing.
It reads the living documents, the code, the tests and the workflows, and this
test holds the list.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _check():
    spec = importlib.util.spec_from_file_location("check_traceability",
                                                  REPO / "scripts" / "check_traceability.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_traceability"] = module
    spec.loader.exec_module(module)
    return module


def test_it_reads_these_and_nothing_else():
    check = _check()
    assert check.CITING == (".kiro", "docs", "src", "scripts", "tests", ".github",
                            "README.md", "CHANGELOG.md", "CONTRIBUTING.md", "CLAUDE.md",
                            "SECURITY.md")
    assert check.SEARCHED == ("src", "tests", "scripts", ".github", "docs")
    assert check.SKIPPED == ("docs/history",)


def test_nothing_it_reads_is_in_the_archive():
    check = _check()
    read = [p.relative_to(REPO).as_posix() for p in check._citing_files(REPO)]
    read += [p.relative_to(REPO).as_posix() for p in check._searched_files()]
    assert read and not [p for p in read if p.startswith("docs/history/")]


def test_the_index_of_the_decisions_is_not_a_decision(tmp_path, monkeypatch):
    """`docs/adr/README.md` lists the records, so it cites no requirement and is not asked
    to: an ADR is a numbered file. Without this the index counted as a new ADR citing
    nothing, and the check failed on the day it was written (2026-12-24)."""
    check = _check()
    adr = tmp_path / "docs" / "adr"
    adr.mkdir(parents=True)
    (adr / "README.md").write_text("# Architecture decisions\n", encoding="utf-8")
    (adr / "0001-cites.md").write_text("Requirement F1.1.\n", encoding="utf-8")
    (adr / "0002-cites-nothing.md").write_text("A decision.\n", encoding="utf-8")
    monkeypatch.setattr(check, "REPO", tmp_path)
    monkeypatch.setattr(check, "requirement_ids", lambda: {"F1.1"})

    assert check.adrs_citing_nothing() == {"0002-cites-nothing"}
