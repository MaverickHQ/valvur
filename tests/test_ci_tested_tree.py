"""A tree a pull request's run already passed is known by its record, and by nothing less.

A phase lands by fast-forward: `main` moves to the pull request's own head commit, and
the push starts every job again on a tree the pull request's run had just passed, 19
minutes on 2026-12-26. `scripts/ci_reuse.py tested` lets the run on `main` know that,
and only that: a pull request's run tests GitHub's merge of the branch into `main`,
whose tree is the head commit's only when the branch stood on `main`. So the pull
request's run records the tree it tested, `git rev-parse HEAD^{tree}`, as the name of
an artifact it writes after every job passed (`record`), and the run on `main` looks
for a record of its own tree, made within the last day for its own commit by a run of
this repository's `ci.yml` that passed.

Anything else runs every check, as before. The API is faked here.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import time
from pathlib import Path

import pytest
from test_ci_image_key import _commit, _git

REPO = Path(__file__).resolve().parent.parent
SHA, OTHER_SHA = "a" * 40, "b" * 40
OURS, FORK = 1351, 9999


def _script():
    spec = importlib.util.spec_from_file_location("ci_reuse", REPO / "scripts" / "ci_reuse.py")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["ci_reuse"] = module
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    """A checkout with one commit, as the run on `main` has it; returns its tree."""
    root = tmp_path / "checkout"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _commit(root, {"a.txt": "a\n"}, at=1_000_000)
    monkeypatch.chdir(root)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/valvur")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    monkeypatch.setenv("GITHUB_SHA", SHA)
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setenv("GITHUB_RUN_ID", "777")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    return _git(root, "rev-parse", "HEAD^{tree}")


def _ago(hours: float) -> str:
    """The time `hours` ago, as GitHub writes one."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - hours * 3600))


def _record(run: int, tree: str, *, sha: str = SHA, head_repository: int = OURS,
            expired: bool = False, hours: float = 1) -> dict:
    return {"id": run * 10, "name": f"tested-{tree}", "expired": expired,
            "created_at": _ago(hours),
            "workflow_run": {"id": run, "repository_id": OURS,
                             "head_repository_id": head_repository,
                             "head_branch": "feature", "head_sha": sha}}


def _run(run: int, *, event: str = "pull_request", sha: str = SHA,
         status: str = "completed", conclusion: str | None = "success",
         path: str = ".github/workflows/ci.yml", head: str = "owner/valvur",
         attempt: int = 1, hours: float = 1.5, started: float | None = None) -> dict:
    """A run as the API gives it: created `hours` ago, and its newest attempt started
    then too unless `started` says otherwise."""
    return {"id": run, "event": event, "head_branch": "feature", "path": path,
            "status": status, "conclusion": conclusion, "head_sha": sha,
            "run_attempt": attempt, "created_at": _ago(hours),
            "run_started_at": _ago(hours if started is None else started),
            "repository": {"full_name": "owner/valvur"},
            "head_repository": {"full_name": head}}


class Api:
    def __init__(self, artifacts: list[dict], runs: list[dict]):
        self.artifacts, self.runs, self.asked = artifacts, {r["id"]: r for r in runs}, []

    def __call__(self, path: str) -> dict:
        self.asked.append(path)
        if path.startswith("actions/artifacts?"):
            return {"total_count": len(self.artifacts), "artifacts": self.artifacts}
        return self.runs[int(path.removeprefix("actions/runs/"))]


def _ask(api, tmp_path, capsys) -> tuple[dict[str, str], str]:
    output = tmp_path / "output"
    output.write_text("")
    assert _script().main(["tested"], fetch=api) == 0
    wrote = dict(line.split("=", 1) for line in output.read_text().splitlines())
    return wrote, capsys.readouterr().out


def test_a_record_of_this_tree_for_this_commit_by_a_run_that_passed_is_the_proof(
        checkout, tmp_path, capsys):
    api = Api([_record(41, checkout)], [_run(41)])

    wrote, printed = _ask(api, tmp_path, capsys)

    assert wrote == {"tested": "true", "run": "41"}
    assert api.asked[0] == f"actions/artifacts?name=tested-{checkout}&per_page=100"
    assert "run 41" in printed and checkout in printed


def test_the_tree_looked_for_is_this_checkouts_own(checkout, tmp_path, capsys):
    """A record of another tree is not found, because it is not asked for: a pull
    request's run on a branch that did not stand on `main` tested the merge's tree."""
    merged = "c" * 40
    api = Api([_record(41, merged)], [_run(41)])

    wrote, printed = _ask(api, tmp_path, capsys)

    assert wrote == {}
    assert f"tested-{checkout}" in api.asked[0] and merged not in api.asked[0]
    assert "runs every check" in printed


def test_no_record_runs_every_check(checkout, tmp_path, capsys):
    wrote, printed = _ask(Api([], []), tmp_path, capsys)

    assert wrote == {}
    assert "runs every check" in printed


def test_a_record_made_for_another_commit_is_not_this_commits(checkout, tmp_path, capsys):
    """The same tree under another commit has another history, which tests read."""
    by_record = Api([_record(42, checkout, sha=OTHER_SHA)], [_run(42, sha=OTHER_SHA)])
    assert _ask(by_record, tmp_path, capsys)[0] == {}
    assert len(by_record.asked) == 1

    by_run = Api([_record(43, checkout)], [_run(43, sha=OTHER_SHA)])
    assert _ask(by_run, tmp_path, capsys)[0] == {}


def test_a_forks_record_proves_nothing(checkout, tmp_path, capsys):
    by_record = Api([_record(44, checkout, head_repository=FORK)],
                    [_run(44, head="someone/valvur")])
    assert _ask(by_record, tmp_path, capsys)[0] == {}
    assert len(by_record.asked) == 1

    by_run = Api([_record(45, checkout)], [_run(45, head="someone/valvur")])
    assert _ask(by_run, tmp_path, capsys)[0] == {}


@pytest.mark.parametrize("run", [
    _run(46, conclusion="failure"), _run(46, conclusion="cancelled"),
    _run(46, conclusion="skipped"), _run(46, status="in_progress", conclusion=None),
    _run(46, event="push"), _run(46, event="workflow_dispatch"),
    _run(46, path=".github/workflows/other.yml"),
])
def test_only_a_pull_requests_run_of_ci_that_passed_counts(checkout, tmp_path, capsys, run):
    wrote, printed = _ask(Api([_record(46, checkout)], [run]), tmp_path, capsys)

    assert wrote == {}
    assert "run 46" in printed and "runs every check" in printed


def test_an_expired_record_is_not_there(checkout, tmp_path, capsys):
    assert _ask(Api([_record(47, checkout, expired=True)], [_run(47)]), tmp_path, capsys)[0] == {}


def test_a_later_run_that_passed_counts_when_an_earlier_one_did_not(checkout, tmp_path, capsys):
    api = Api([_record(48, checkout, hours=5), _record(49, checkout, hours=1)],
              [_run(48), _run(49, conclusion="failure")])

    assert _ask(api, tmp_path, capsys)[0] == {"tested": "true", "run": "48"}


def test_a_run_is_proof_for_a_day(checkout, tmp_path, capsys):
    """The suites that scan read the day's data: a tree that passed last week has not
    passed today's. The day is counted from the run's beginning, which no result of
    its own is older than, and not from the record, which is written last."""
    fresh = Api([_record(50, checkout, hours=22)], [_run(50, hours=23)])
    assert _ask(fresh, tmp_path, capsys)[0] == {"tested": "true", "run": "50"}

    old = Api([_record(51, checkout, hours=22)], [_run(51, hours=25)])
    wrote, printed = _ask(old, tmp_path, capsys)
    assert wrote == {}
    assert "run 51" in printed and "more than a day ago" in printed
    assert _script().FRESH == 24 * 60 * 60


def test_a_record_a_re_run_wrote_over_old_results_is_no_proof(checkout, tmp_path, capsys):
    """*Re-run failed jobs* repeats the failed jobs and the ones that wait on them, the
    record's among them, and leaves every other job's result as it was. A run first
    made twenty days ago then writes a record that is minutes old."""
    re_run = Api([_record(52, checkout, hours=0.1)],
                 [_run(52, attempt=2, hours=20 * 24, started=0.2)])

    wrote, printed = _ask(re_run, tmp_path, capsys)

    assert wrote == {}
    assert "run 52" in printed and "a run that was run again" in printed


def test_only_a_runs_first_attempt_is_proof_however_new(checkout, tmp_path, capsys):
    """One rule, with no reading of which results a later attempt kept."""
    for attempt in (2, 3):
        api = Api([_record(53, checkout, hours=0.1)], [_run(53, attempt=attempt, hours=1)])
        wrote, printed = _ask(api, tmp_path, capsys)
        assert wrote == {}, attempt
        assert "a run that was run again" in printed


def test_a_first_attempt_that_began_over_a_day_ago_is_no_proof_whatever_its_record_says(
        checkout, tmp_path, capsys):
    """Neither time alone: the run was created then, or its attempt started then."""
    for run in (_run(54, hours=20 * 24, started=1), _run(54, hours=1, started=20 * 24)):
        wrote, printed = _ask(Api([_record(54, checkout, hours=0.1)], [run]), tmp_path, capsys)
        assert wrote == {}
        assert "more than a day ago" in printed


@pytest.mark.parametrize("field", ["run_attempt", "created_at", "run_started_at"])
def test_a_run_that_does_not_say_when_or_which_attempt_is_no_proof(checkout, tmp_path,
                                                                 capsys, field):
    run = _run(55)
    del run[field]

    wrote, printed = _ask(Api([_record(55, checkout)], [run]), tmp_path, capsys)

    assert wrote == {}
    assert "::warning::" in printed and "runs every check" in printed


@pytest.mark.parametrize(("variable", "value"), [
    ("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_EVENT_NAME", "schedule"),
    ("GITHUB_REF", "refs/heads/feature"), ("GITHUB_REF", "refs/tags/v1.0.0"),
    ("GITHUB_REF", "refs/tags/main"), ("GITHUB_REF", "main"),
    ("GITHUB_RUN_ATTEMPT", "2"),
])
def test_only_the_first_run_of_a_push_to_main_looks_at_all(checkout, tmp_path, capsys,
                                                         monkeypatch, variable, value):
    """A pull request's run is the one that tests. A re-run of the run on `main` is the
    way to make it run every check."""
    monkeypatch.setenv(variable, value)
    api = Api([_record(41, checkout)], [_run(41)])

    wrote, printed = _ask(api, tmp_path, capsys)

    assert wrote == {} and api.asked == []
    assert "runs every check" in printed


@pytest.mark.parametrize("answer", [OSError("no network"), ValueError("not JSON"),
                                    {"message": "Resource not accessible"}, {"artifacts": [7]}])
def test_an_answer_that_cannot_be_read_runs_every_check_and_says_so(checkout, tmp_path,
                                                                   capsys, answer):
    def api(path: str) -> dict:
        if isinstance(answer, Exception):
            raise answer
        return answer

    wrote, printed = _ask(api, tmp_path, capsys)

    assert wrote == {}
    assert "::warning::" in printed and "runs every check" in printed


def _needs(**results: str) -> str:
    return json.dumps({job: {"result": result, "outputs": {}}
                       for job, result in results.items()})


def test_the_record_is_this_checkouts_tree_once_every_job_passed(checkout, tmp_path, capsys,
                                                                 monkeypatch):
    monkeypatch.setenv("NEEDS", _needs(guard="success", test="success", e2e="success"))
    (tmp_path / "output").write_text("")

    assert _script().main(["record"]) == 0

    assert (tmp_path / "output").read_text() == f"tree={checkout}\n"
    assert checkout in capsys.readouterr().out


@pytest.mark.parametrize("result", ["failure", "skipped", "cancelled", ""])
def test_no_record_is_made_when_a_job_did_not_pass(checkout, tmp_path, capsys, monkeypatch,
                                                  result):
    monkeypatch.setenv("NEEDS", _needs(guard="success", selfscan=result, e2e="success"))
    (tmp_path / "output").write_text("")

    assert _script().main(["record"]) == 1

    assert (tmp_path / "output").read_text() == ""
    assert "selfscan" in capsys.readouterr().out


@pytest.mark.parametrize("needs", ["{}", "", "null", "not json"])
def test_no_record_is_made_of_no_jobs_at_all(checkout, tmp_path, monkeypatch, needs):
    monkeypatch.setenv("NEEDS", needs)
    (tmp_path / "output").write_text("")

    assert _script().main(["record"]) == 1
    assert (tmp_path / "output").read_text() == ""
