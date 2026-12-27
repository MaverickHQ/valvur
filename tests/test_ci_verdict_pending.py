"""A check the run on `main` has not reached yet is pending, not read from an older run.

GitHub makes a job's check run when the jobs it waits on have ended. Every check
`main`'s protection requires waits on another job of `ci.yml`: on the image, on the
question whether the tree was tested, and `end-to-end (real container)` on every part
of the end-to-end suites besides. Until then the commit carries no check run of that
name from the run the push started, and `scripts/ci_verdict.py`, which the release
reads the verdict with, saw nothing pending under the name: it took the pull request
run's older success on the same commit, or called the check missing.

A run of `ci.yml` is known from its first jobs, which exist as soon as it starts, and
a commit's check runs say which run each is of (`check_suite.id`, one a run: measured
on 9092a6b on 2026-12-27, where the pull request's run and the push's each had one).
A required check with no check run in such a run is pending, and waited for.

The network is faked here, as every test fakes it.
"""

from __future__ import annotations

import re
from pathlib import Path

from test_ci_verdict import SHA, _run, _script

REPO = Path(__file__).resolve().parent.parent
CI = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
PULL_REQUEST, PUSH, OTHER = 11, 22, 33
PROOF, IMAGE = "this tree, tested already?", "the image, built once (amd64)"
E2E = "end-to-end (real container)"


def _of(suite: int, name: str, conclusion: str | None = "success", **how) -> dict:
    """A check run of the workflow run whose check suite is `suite`."""
    return {**_run(name, conclusion, **how), "check_suite": {"id": suite}}


def _passed(suite: int, *, at: str = "2026-10-04T09:00:00Z", but: tuple[str, ...] = ()) -> list:
    """A run of `ci.yml` that ended with every required check green, `but` left out."""
    return [_of(suite, PROOF, at=at), _of(suite, IMAGE, at=at),
            *(_of(suite, name, at=at) for name in _script().REQUIRED if name not in but)]


def test_a_check_the_newer_run_has_not_reached_is_pending_whatever_an_older_run_said():
    """The push's run has its first jobs and nothing else yet; the pull request's run
    on the same commit passed everything an hour before."""
    script = _script()
    runs = [*_passed(PULL_REQUEST),
            _of(PUSH, PROOF, at="2026-10-04T10:00:10Z"),
            _of(PUSH, IMAGE, None, status="in_progress")]

    assert set(script.judge(runs).values()) == {"pending"}


def test_the_end_to_end_check_is_pending_while_its_parts_run():
    """Its job is made when all eight parts have ended."""
    script = _script()
    runs = [*_passed(PULL_REQUEST), *_passed(PUSH, at="2026-10-04T10:05:00Z", but=(E2E,)),
            _of(PUSH, "end-to-end (real container, amd64), e2e-1of2", None, status="in_progress")]

    verdicts = script.judge(runs)

    assert verdicts.pop(E2E) == "pending"
    assert set(verdicts.values()) == {"success"}


def test_it_is_pending_between_a_jobs_end_and_the_making_of_the_next():
    """Nothing in the run is unfinished for a moment: the image is built, the parts
    not yet made. The check is still one the run has not reached."""
    runs = [*_passed(PULL_REQUEST), *_passed(PUSH, at="2026-10-04T10:05:00Z", but=(E2E,))]

    assert all(run["status"] == "completed" for run in runs)
    assert _script().judge(runs)[E2E] == "pending"


def test_the_tag_waits_for_the_run_on_main_and_judges_what_it_says(tmp_path, monkeypatch):
    script = _script()
    early = [*_passed(PULL_REQUEST), _of(PUSH, PROOF), _of(PUSH, IMAGE, None, status="queued")]
    ended = [*_passed(PULL_REQUEST), *_passed(PUSH, at="2026-10-04T10:20:00Z", but=(E2E,)),
             _of(PUSH, E2E, "failure", at="2026-10-04T10:20:00Z")]
    answers = iter([early, ended])
    slept: list[float] = []
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))

    code = script.main([SHA, "--wait", "60"], fetch=lambda sha: next(answers), sleep=slept.append)

    # Not the pull request run's success: the newer run's failure, once it is there.
    assert code == 1 and slept == [30]
    assert "verdict=failed" in (tmp_path / "output").read_text()


def test_a_run_that_never_reaches_a_check_is_unreadable_once_the_wait_is_over(
        tmp_path, capsys, monkeypatch):
    runs = [*_passed(PULL_REQUEST), *_passed(PUSH, but=(E2E,))]
    slept: list[float] = []
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))

    code = _script().main([SHA, "--wait", "60"], fetch=lambda sha: runs, sleep=slept.append)

    assert code == 0 and slept == [30, 30]
    assert "verdict=unreadable" in (tmp_path / "output").read_text()
    assert f"::warning::{E2E}: pending" in capsys.readouterr().out


def test_two_runs_that_both_reached_every_check_are_judged_as_before():
    script = _script()
    runs = [*_passed(PULL_REQUEST), *_passed(PUSH, at="2026-10-04T10:20:00Z")]

    assert set(script.judge(runs).values()) == {"success"}
    runs.append(_of(PUSH, E2E, "failure", at="2026-10-04T10:30:00Z"))
    assert script.judge(runs)[E2E] == "failure"


def test_another_workflows_run_makes_nothing_pending():
    """The Scorecard, the fuzzer and the Score run on the same commit, each a run of
    its own, and none of them has a job called as `ci.yml`'s first jobs are."""
    runs = [*_passed(PULL_REQUEST), _of(OTHER, "the Scorecard"),
            _of(OTHER + 1, "the parsers, fuzzed briefly", None, status="in_progress")]

    assert set(_script().judge(runs).values()) == {"success"}


def test_check_runs_that_do_not_say_which_run_they_are_of_are_judged_as_before():
    """An answer without `check_suite`, or with none: the reader falls back to what it
    did, and does not fail."""
    script = _script()
    plain = [_run(name) for name in script.REQUIRED]
    unnamed = [{**_run(PROOF), "check_suite": None}, _run(IMAGE)]

    assert set(script.judge([*plain, *unnamed]).values()) == {"success"}


def _job(name: str) -> str:
    """The job of `ci.yml` whose check run is called `name`."""
    body = CI.split("\njobs:\n", 1)[1]
    keys = list(re.finditer(r"(?m)^  ([a-z][\w-]*):$", body))
    for i, key in enumerate(keys):
        job = body[key.end():keys[i + 1].start() if i + 1 < len(keys) else len(body)]
        pattern = re.escape(re.search(r"(?m)^    name: (.+)$", job)[1])
        pattern = re.sub(r"\\\$\\\{\\\{\\ matrix\\\.\w+\\ \\\}\\\}", ".+", pattern)
        listed = re.findall(r"(?m)^          - name: (.+)$", job)
        if re.fullmatch(pattern, name) and (not listed or name in listed):
            return job
    raise AssertionError(f"no job of ci.yml is called {name}")


def _needs(job: str) -> list[str]:
    inline = re.search(r"(?m)^    needs: (.+)$", job)
    if inline:
        return [name.strip() for name in inline[1].strip("[]").split(",")]
    listed = re.search(r"(?m)^    needs:\n((?:      - [\w-]+\n)+)", job)
    return re.findall(r"- ([\w-]+)", listed[1]) if listed else []


def test_the_first_jobs_named_are_ci_ymls_and_every_required_check_waits_on_one():
    """What the rule stands on: a job named in `STARTS` waits on nothing and has no
    condition, so its check run is there from the run's start; and no required check
    is itself a first job, or the rule would have nothing to say about it."""
    script = _script()
    body = CI.split("\njobs:\n", 1)[1]
    by_key = {key: _job_by_key(body, key) for key in re.findall(r"(?m)^  ([a-z][\w-]*):$", body)}
    first = set()
    for name in script.STARTS:
        job = _job(name)
        assert not _needs(job) and not re.search(r"(?m)^    if:", job), name
        first |= {key for key, text in by_key.items() if text == job}

    assert first == {"proof", "image"}
    for name in script.REQUIRED:
        waits, seen = _needs(_job(name)), set()
        while waits:
            key = waits.pop()
            if key not in seen:
                seen.add(key)
                waits += _needs(by_key[key])
        assert seen & first, name


def _job_by_key(body: str, key: str) -> str:
    start = re.search(rf"(?m)^  {re.escape(key)}:$", body).end()
    following = re.search(r"(?m)^  [a-z][\w-]*:$", body[start:])
    return body[start:start + following.start()] if following else body[start:]
