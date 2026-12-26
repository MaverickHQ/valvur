"""A superseded run of a pull request is cancelled; a run on `main` never is.

Until this, a push to a pull request left the run of the commit before it going: twenty
minutes of runners whose verdict nobody would read, ahead of the new run in the queue.
`ci.yml` puts the runs of one pull request in one group and cancels the older.

A run that is not a pull request's has a group of its own, so it is neither cancelled
nor made to wait. `cancel-in-progress: false` alone would not do that: GitHub lets one
run of a group wait, and a newer one takes the place of the one waiting ("any existing
`pending` job or workflow in the same concurrency group will be canceled", the workflow
syntax's `concurrency`, read 2026-12-26). Two landings in a row would lose the first's
run. The release keeps its own rule, which this does not touch.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"


def _concurrency(workflow: str) -> dict[str, str]:
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    block = re.search(r"(?m)^concurrency:\n((?:  .+\n)+)", text)
    assert block, f"{workflow} has no top-level concurrency"
    return {key: value.strip() for key, value in
            (line.strip().split(": ", 1) for line in block[1].splitlines())}


def _value(term: str, context: dict[str, object]) -> object:
    term = term.strip()
    if term.startswith("'"):
        return term.strip("'")
    return context.get(term.removeprefix("github."), "")


def _evaluate(expression: str, context: dict[str, object]) -> object:
    """The two forms the block uses: `a || b` and `a == 'text'`, over the `github`
    context."""
    if "==" in expression:
        left, right = expression.split("==")
        return _value(left, context) == _value(right, context)
    return next((value for value in (_value(term, context) for term in expression.split("||"))
                 if value), "")


def _render(text: str, context: dict[str, object]) -> str:
    def one(match: re.Match[str]) -> str:
        value = _evaluate(match[1], context)
        return str(value).lower() if isinstance(value, bool) else str(value)
    return re.sub(r"\$\{\{(.+?)\}\}", one, text)


def _run(event: str, run_id: int, pull_request: int | None = None) -> dict[str, object]:
    return {"event_name": event, "run_id": run_id,
            "event.pull_request.number": pull_request or ""}


def test_two_runs_of_one_pull_request_share_a_group_and_the_older_is_cancelled():
    rule = _concurrency("ci.yml")
    first, second = _run("pull_request", 101, 7), _run("pull_request", 102, 7)

    assert _render(rule["group"], first) == _render(rule["group"], second)
    assert _render(rule["cancel-in-progress"], second) == "true"
    # Another pull request's runs are another group.
    assert _render(rule["group"], _run("pull_request", 103, 8)) != _render(rule["group"], first)


def test_a_run_on_main_shares_its_group_with_no_other_run():
    rule = _concurrency("ci.yml")
    landing, next_landing = _run("push", 201), _run("push", 202)

    assert _render(rule["group"], landing) != _render(rule["group"], next_landing)
    assert _render(rule["cancel-in-progress"], landing) == "false"
    # Nor with a pull request whose number is its run's.
    assert _render(rule["group"], _run("pull_request", 300, 201)) != _render(rule["group"],
                                                                            landing)


def test_only_a_pull_request_is_what_the_rule_cancels():
    """Whatever starts a run of `ci.yml` later, a schedule or a dispatch, is not
    cancelled either: the rule names the one event it cancels."""
    rule = _concurrency("ci.yml")
    assert rule["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"
    for event in ("push", "schedule", "workflow_dispatch", "merge_group"):
        assert _render(rule["cancel-in-progress"], _run(event, 1)) == "false", event


def test_the_group_reads_nothing_a_pull_request_writes():
    """A branch's name is its author's text. The group is built from the event's name, the
    pull request's number and the run's, which GitHub assigns."""
    rule = _concurrency("ci.yml")
    read = set(re.findall(r"github\.[\w.]+", rule["group"]))
    assert read == {"github.event_name", "github.event.pull_request.number", "github.run_id"}


def test_the_release_is_never_cancelled():
    rule = _concurrency("release.yml")
    assert rule == {"group": "release", "cancel-in-progress": "false"}
