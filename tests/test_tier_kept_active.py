"""R53.8, closing R49.8's fifth behaviour: a rule the owner keeps active is a row too.

ADR-0033 makes a rule under the bar on maintained code inventory. On 2026-11-24 the owner
kept two of zizmor's active all the same, `dangerous-triggers` and `template-injection`:
demoting either takes five points from the infrastructure track, and they are not valvur's
rules to narrow. An exception nobody can read is a rule left active by accident, so it is
written in the one tier table, `tier = "active"`, with who decided and when. Such a row
makes nothing inventory. `tier_disagreements` holds it to the measurement as it holds every
other row, and says when the rule is no longer under the bar and the row can go.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts" / "eval"))

import rule_precision

from valvur import tiers
from valvur.findings import Finding

REPO = Path(__file__).resolve().parent.parent


def _measured(others: dict[tuple[str, str], tuple[int, int]]) -> dict:
    return {"rules": {},
            "others": [{"scanner": scanner, "rule": rule,
                        "corpus": {"findings": tp + fp, "judged": tp + fp, "tp": tp, "fp": fp,
                                   "sampled": False}, "planted": {"tp": 0, "fp": 0}}
                       for (scanner, rule), (tp, fp) in others.items()]}


def _row(scanner: str, rule: str, tp: int, fp: int) -> SimpleNamespace:
    return SimpleNamespace(scanner=scanner, id=rule, tp=tp, fp=fp)


def test_the_two_rules_the_owner_kept_active_are_rows_and_say_who_decided():
    kept = {(row.scanner, row.id): row for row in tiers.kept_active()}

    assert sorted(kept) == [("zizmor", "dangerous-triggers"), ("zizmor", "template-injection")]
    assert (kept["zizmor", "dangerous-triggers"].tp,
            kept["zizmor", "dangerous-triggers"].fp) == (5, 7)
    assert (kept["zizmor", "template-injection"].tp,
            kept["zizmor", "template-injection"].fp) == (0, 20)
    for row in kept.values():
        assert row.decided == "the owner, 2026-11-24"
        assert row.reason


@pytest.mark.parametrize("rule", ["dangerous-triggers", "template-injection"])
def test_a_rule_kept_active_makes_no_finding_inventory(rule):
    finding = Finding(rule=rule, path=".github/workflows/ci.yml", line=3,
                      title="a workflow finding", sources=("zizmor",))

    assert (rule, "zizmor") not in {(row.id, row.scanner) for row in tiers.rows()}
    [after] = tiers.apply([finding])
    assert after.inventory is False and after.title == "a workflow finding"


def test_a_rule_under_the_bar_and_kept_active_with_the_measurements_counts_is_not_named():
    measured = _measured({("zizmor", "template-injection"): (0, 20)})

    assert rule_precision.tier_disagreements([], measured) == [
        "zizmor template-injection: 0 true of 20 on the corpus, under the bar, and has no row"]
    assert rule_precision.tier_disagreements(
        [], measured, kept=[_row("zizmor", "template-injection", 0, 20)]) == []


def test_a_kept_active_row_whose_counts_are_not_the_measurements_is_named():
    measured = _measured({("zizmor", "template-injection"): (0, 20)})

    assert rule_precision.tier_disagreements(
        [], measured, kept=[_row("zizmor", "template-injection", 0, 18)]) == [
        "zizmor template-injection: its kept-active row says 0 true and 18 false, and the "
        "measurement 0 and 20"]


def test_a_kept_active_row_for_a_rule_no_longer_under_the_bar_is_named_so_it_can_go():
    measured = _measured({("zizmor", "dangerous-triggers"): (7, 6)})

    assert rule_precision.tier_disagreements(
        [], measured, kept=[_row("zizmor", "dangerous-triggers", 7, 6)]) == [
        "zizmor dangerous-triggers: kept active by a row, and no longer under the bar: the "
        "row can go"]


def test_a_kept_active_row_for_a_rule_the_measurement_does_not_have_is_named():
    assert rule_precision.tier_disagreements(
        [], _measured({}), kept=[_row("zizmor", "gone", 0, 9)]) == [
        "zizmor gone: its kept-active row says 0 true and 9 false, and the measurement has "
        "no such rule"]


def test_a_rule_named_both_as_inventory_and_as_kept_active_is_named():
    measured = _measured({("zizmor", "template-injection"): (0, 20)})

    assert rule_precision.tier_disagreements(
        [_row("zizmor", "template-injection", 0, 20)], measured,
        kept=[_row("zizmor", "template-injection", 0, 20)]) == [
        "zizmor template-injection: named both as inventory and as kept active"]


def test_on_the_real_table_and_the_real_measurement_nothing_is_named():
    """R49.8's fifth behaviour, which the owner's decision of 2026-11-24 let close."""
    measured = json.loads((REPO / "tests" / "eval" / "rules-measured.json").read_text())

    assert rule_precision.tier_disagreements(
        tiers.rows(), measured, kept=tiers.kept_active()) == []
