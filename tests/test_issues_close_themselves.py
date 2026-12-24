"""R28.3: a scheduled job's issue closes itself when the next run passes (D64b).

The issue-on-failure action opened one issue per failing workflow and commented on it
after that. Closing it was the owner's: #147 and #170 were closed by hand once their
cause had passed, and #181 stayed open after. Now each workflow that files an issue on
failure closes it, through the same action, when a later run of the same job passes.

Amended 2026-12-24. The acceptance set's, the Score's and the corpus's issues each say
"dispatch this workflow again" after the fix, and until now only a scheduled pass closed
the first two: on 2026-12-11 three passes dispatched on `main` closed nothing, and #317,
#318 and #324 were closed by hand. A pass on `main` closes them now, whatever started the
run. A pull request's pass, or a branch's, is not `main`'s, and closes nothing.
"""

from __future__ import annotations

import re
from pathlib import Path

from tracked import files

REPO = Path(__file__).resolve().parent.parent
ACTION = (REPO / ".github" / "actions" / "file-issue" / "action.yml").read_text()
WORKFLOWS = files(REPO, ".github/workflows", "*.yml")


def _steps(text: str) -> list[str]:
    # A step ends where the next job begins: a job's own `if:` is not its last step's
    # (R43.4 put the first job-level `if:` after a step that files an issue).
    steps = re.split(r"\n\s+- (?=name:|uses:|if:|id:)", text)
    return [re.split(r"\n  [a-z][\w-]*:\n", step, maxsplit=1)[0] for step in steps]


def _issue_steps(text: str) -> list[dict[str, str]]:
    found = []
    for step in _steps(text):
        if "uses: ./.github/actions/file-issue" not in step:
            continue
        field = {key: _unquoted(value.strip()) for key, value in
                 re.findall(r"^\s*(if|title|passed):\s*(.+)$", step, re.M)}
        found.append(field)
    return found


def _unquoted(value: str) -> str:
    """A YAML scalar without the pair of quotes around it. Only a pair: a condition may
    end in a quoted string of its own."""
    if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def _mirrors(condition: str) -> set[str]:
    """The conditions under which a run passed, from the one under which it failed. In
    a job that runs after the jobs it needs, `failure()` is theirs, and a pass is said by
    their results, since `success()` there is ambiguous."""
    assert "failure()" in condition, condition
    return {condition.replace("failure()", "success()"),
            condition.replace("failure()", "!contains(needs.*.result, 'failure')")}


#: A pass on `main`, whatever started the run: a schedule or the owner's dispatch. On a
#: pull request `github.ref` is `refs/pull/<n>/merge`, and on a branch it is the branch.
ON_MAIN = "success() && github.ref == 'refs/heads/main'"
#: The workflows whose issue tells the owner to dispatch the workflow again after the fix.
DISPATCHED_AFTER_A_FIX = ("acceptance.yml", "corpus.yml", "eval.yml")


def test_the_action_closes_the_open_issue_of_its_title_when_told_the_run_passed():
    inputs = ACTION.split("\ninputs:", 1)[1].split("\nruns:", 1)[0]
    assert re.search(r"^  passed:\n(?:    .+\n)*?    default: ['\"]?false", inputs, re.M)
    run = ACTION.split("run: |", 1)[1]

    assert "gh issue close" in run
    # Only the issue of this exact title: the search is fuzzy, the close must not be.
    assert "select(.title == $ENV.TITLE)" in run


def test_the_failure_half_still_needs_what_failed_and_why():
    run = ACTION.split("run: |", 1)[1]

    assert re.search(r'\[ -z "\$FAILED" \] \|\| \[ -z "\$BODY" \]', run)


def test_every_workflow_that_files_an_issue_on_failure_closes_it_on_success():
    files = 0
    for workflow in WORKFLOWS:
        steps = _issue_steps(workflow.read_text())
        opened = [s for s in steps if s.get("passed", "false") != "true"]
        closed = {(s["title"], s["if"]) for s in steps if s.get("passed") == "true"}
        for step in opened:
            files += 1
            pairs = {(step["title"], c) for c in (*_mirrors(step["if"]), ON_MAIN)}
            assert pairs & closed, f"{workflow.name}: nothing closes '{step['title']}'"
    assert files >= 9, "the scheduled workflows' issue steps were not found"


def test_a_pass_on_main_closes_the_issue_whatever_started_the_run():
    for name in DISPATCHED_AFTER_A_FIX:
        text = (REPO / ".github" / "workflows" / name).read_text()
        closing = [s for s in _issue_steps(text) if s.get("passed") == "true"]

        assert closing, name
        for step in closing:
            assert step["if"] == ON_MAIN, f"{name}: '{step['title']}' closes on {step['if']}"


def test_a_pull_request_s_failure_still_files_nothing():
    """What files an issue is unchanged by the amendment: where a pull request can start
    the workflow, only a scheduled run files, and GitHub starts those on `main` alone."""
    for name in DISPATCHED_AFTER_A_FIX:
        text = (REPO / ".github" / "workflows" / name).read_text()
        filing = [s for s in _issue_steps(text) if s.get("passed", "false") != "true"]

        assert filing, name
        if "\n  pull_request:" in text.split("\npermissions:", 1)[0]:
            for step in filing:
                assert step["if"] == "failure() && github.event_name == 'schedule'", name
