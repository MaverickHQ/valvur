"""R53.5: a Scanner upgrade is accepted on the same judged Findings, not on the Score.

Measured on 2026-11-24: under Opengrep 2.0.0 valvur stopped reading `tests/`, `build/`,
`dist/` and `vendor/`, and the Score rose from 76.8 to 77.5, because false findings in
directories no longer read were gone. The ratchet compares scores, so it passed.
`scripts/eval/same_judged.py` compares what was judged: each rule's counts on the corpus,
each Scanner's count of Findings there, and the paths a Scanner's golden says it scanned.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _script():
    spec = importlib.util.spec_from_file_location(
        "same_judged", REPO / "scripts" / "eval" / "same_judged.py")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["same_judged"] = module
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def _report(root: Path, name: str, *, score: float, cookie: tuple[int, int] | None = (0, 8),
            trivy: int = 1010, hygiene: int = 25) -> Path:
    rules = [{"scanner": "opengrep", "rule": "valvur.python.open-redirect", "tp": 0, "fp": 2}]
    if cookie:
        rules.append({"scanner": "opengrep", "rule": "valvur.python.insecure-cookie",
                      "tp": cookie[0], "fp": cookie[1]})
    path = root / name
    path.write_text(json.dumps({"score": score, "tracks": {"real-code-precision": {
        "score": 29.4, "by_rule": rules,
        "by_scanner": {"opengrep": {"findings": 40, "judged": 10, "tp": 0, "fp": 10},
                       "trivy": {"findings": trivy, "judged": 0, "tp": 0, "fp": 0}},
        "hygiene": [{"scanner": "zizmor", "rule": "unpinned-uses", "tp": hygiene, "fp": 0}],
    }}}))
    return path


def _golden(root: Path, name: str, scanned: list[str]) -> Path:
    path = root / name
    path.write_text(json.dumps({"results": [], "paths": {"scanned": scanned}}))
    return path


def test_the_same_judged_findings_are_accepted(tmp_path, capsys):
    before = _report(tmp_path, "before.json", score=76.8)
    after = _report(tmp_path, "after.json", score=76.9)

    assert _script().main([str(before), str(after)]) == 0
    assert "the same judged Findings" in capsys.readouterr().out


def test_a_rule_with_fewer_judged_findings_is_refused_by_name_though_the_score_rose(
        tmp_path, capsys):
    before = _report(tmp_path, "before.json", score=76.8)
    after = _report(tmp_path, "after.json", score=77.5, cookie=None)

    assert _script().main([str(before), str(after)]) == 1

    out = capsys.readouterr().out
    assert "opengrep valvur.python.insecure-cookie: 0 true and 8 false before, none after" in out
    assert "the Score rose, 76.8 to 77.5" in out, "a rise is said to be no answer"


def test_a_scanner_that_reports_fewer_findings_on_the_corpus_is_named(tmp_path, capsys):
    before = _report(tmp_path, "before.json", score=76.8)
    after = _report(tmp_path, "after.json", score=76.8, trivy=700)

    assert _script().main([str(before), str(after)]) == 1
    assert "trivy: 1010 Findings on the corpus before, 700 after" in capsys.readouterr().out


def test_a_hygiene_rule_that_moved_is_named(tmp_path, capsys):
    before = _report(tmp_path, "before.json", score=76.8)
    after = _report(tmp_path, "after.json", score=76.8, hygiene=20)

    assert _script().main([str(before), str(after)]) == 1
    assert "zizmor unpinned-uses" in capsys.readouterr().out


def test_a_golden_that_scanned_fewer_paths_is_refused_and_says_which(tmp_path, capsys):
    before = _report(tmp_path, "before.json", score=76.8)
    after = _report(tmp_path, "after.json", score=76.8)
    old = _golden(tmp_path, "old.json", ["/workspace/app.py", "/workspace/tests/test_a.py"])
    new = _golden(tmp_path, "new.json", ["/workspace/app.py"])

    code = _script().main([str(before), str(after), "--goldens", str(old), str(new)])

    assert code == 1
    assert "no longer scanned: /workspace/tests/test_a.py" in capsys.readouterr().out
    assert _script().main([str(before), str(after), "--goldens", str(old), str(old)]) == 0


def test_a_report_that_cannot_be_read_exits_2(tmp_path, capsys):
    before = _report(tmp_path, "before.json", score=76.8)
    broken = tmp_path / "broken.json"
    broken.write_text('{"tracks": {}}')

    assert _script().main([str(before), str(broken)]) == 2
    assert _script().main([str(before), str(tmp_path / "missing.json")]) == 2
