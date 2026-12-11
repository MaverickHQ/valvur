"""The tier table: which rules' Findings are inventory (D82c, D82d, ADR-0033).

Opengrep's adapter marks a Finding `inventory` from the rule's own YAML, which serves the
four sink rules (D47a). A vendored rule may not be edited, and Gitleaks', Checkov's and
zizmor's rules are not valvur's files. So a rule measured on maintained code and under the
bar there is named in one table, `data/tiers.toml`, by its Scanner and its ID, and its
Findings are inventory: in `findings.json`, never active, never counted by the verdict or
the gate. The table is package data, read once; nothing in a project changes it.

A rule under the bar that the owner keeps active all the same has a row too, `tier =
"active"`, with who decided and when (R53.8): an exception is written down, never left to
be found. Such a row makes nothing inventory. `kept_active` returns them, and the
measurement's check holds each to its counts and says when it can go.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import cache
from pathlib import Path

from . import toml_input
from .classtable import WHERE_EXAMPLES_LIVE
from .findings import Finding
from .pathclass import DOCS, EXAMPLE, FIXTURE, TEST

PATH = Path(__file__).parent / "data" / "tiers.toml"
#: Where a row applies. `test material` is the path classes test, fixture, docs and
#: example: a rule that matches a shape, such as a PEM block, is a fixture there in every
#: case measured, and the same rule in `config/` stays active (Requirement 2.5's repair).
EVERYWHERE, TEST_MATERIAL = "everywhere", "test material"
#: What a Finding's title gains when the table makes it inventory (Requirement 3.4): the
#: reader of one Finding sees why it is not active. The sentences are a contract.
WHY = "a rule under the bar on maintained code: listed for review"
_UNDER = {TEST: "under a test path", FIXTURE: "under a fixture path",
          DOCS: "under a documentation path", EXAMPLE: "under an example path"}


@dataclass(frozen=True)
class Row:
    """One rule of one Scanner, with the measurement that put it here."""

    scanner: str
    id: str
    where: str
    tp: int
    fp: int
    reason: str

    def applies(self, finding: Finding) -> bool:
        return (finding.rule == self.id and self.scanner in finding.sources
                and (self.where == EVERYWHERE or finding.context in WHERE_EXAMPLES_LIVE))

    def why(self, finding: Finding) -> str:
        """The clause the Finding's title gains: for test material, the path that decided."""
        if self.where == EVERYWHERE:
            return WHY
        directory = finding.path.rpartition("/")[0]
        return f"{_UNDER[finding.context]} (`{directory}/`): listed for review"


@dataclass(frozen=True)
class Kept:
    """One rule under the bar that stays active, with who decided it and when."""

    scanner: str
    id: str
    tp: int
    fp: int
    reason: str
    decided: str


INVENTORY, ACTIVE = "inventory", "active"


@cache
def _table() -> tuple[tuple[Row, ...], tuple[Kept, ...]]:
    """The table's two kinds of row. A row it cannot read is an error here, never a rule
    left active in silence, and a rule is in the table once."""
    found: list[Row] = []
    kept: list[Kept] = []
    for entry in toml_input.loads(PATH.read_text(encoding="utf-8")).get("rule", []):
        counts = {"tp": int(entry["corpus"]["tp"]), "fp": int(entry["corpus"]["fp"])}
        if entry["tier"] == INVENTORY and entry["where"] in (EVERYWHERE, TEST_MATERIAL):
            found.append(Row(scanner=entry["scanner"], id=entry["id"], where=entry["where"],
                             reason=entry["reason"], **counts))
        elif (entry["tier"] == ACTIVE and entry["where"] == EVERYWHERE
              and str(entry.get("decided", "")).strip()):
            kept.append(Kept(scanner=entry["scanner"], id=entry["id"], reason=entry["reason"],
                             decided=entry["decided"], **counts))
        else:
            raise ValueError(f"{PATH.name}: {entry['id']}: tier {entry['tier']!r} "
                             f"where {entry['where']!r} is not one this version reads, or "
                             "an active row does not say who decided it")
    named = [(row.scanner, row.id) for row in found] + [(k.scanner, k.id) for k in kept]
    twice = sorted({name for name in named if named.count(name) > 1})
    if twice:
        raise ValueError(f"{PATH.name}: named twice: {twice}")
    return tuple(found), tuple(kept)


def rows() -> tuple[Row, ...]:
    """The rules whose Findings are inventory."""
    return _table()[0]


def kept_active() -> tuple[Kept, ...]:
    """The rules under the bar that stay active by a recorded decision. None of them is
    in `rows`, so nothing here ever makes a Finding inventory."""
    return _table()[1]


def row_for(finding: Finding) -> Row | None:
    """The row that names this Finding's rule, if one does."""
    return next((row for row in rows() if row.applies(finding)), None)


def apply(findings: list[Finding]) -> list[Finding]:
    """Each Finding, made inventory where a row names its rule, with the reason in its
    title."""
    kept = []
    for finding in findings:
        row = row_for(finding)
        kept.append(finding if row is None else replace(
            finding, inventory=True, title=f"{finding.title}, {row.why(finding)}"))
    return kept
