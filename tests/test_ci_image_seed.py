"""Where an image a run may reuse comes from: a run of `ci.yml` on a push to `main`.

A run that finds an image already built for its key loads it instead of building for
ten minutes. The key says what the image is; this says who may have built it. Anyone
can open a pull request, and a pull request's run executes the workflow file the pull
request carries, so an artifact from one proves nothing about its content, whatever its
name. `main` moves only by the owner's landing, and a push to it runs the workflow as
it stands on `main`. So `scripts/ci_reuse.py seed` takes an image only from such a
run, and reads the run itself to know it is one: an artifact's own record names a
branch, and a fork has a `main` too. A run names its ref by its short name only, and a
tag can be called `main`; so the run's commit must also be one of `main`'s, as this
checkout has `main` from the remote.

Anything else builds from nothing, as before: no such image, one that expired, an
answer that cannot be read. The API is faked here, as every test fakes the network.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from test_ci_image_key import _commit, _git

REPO = Path(__file__).resolve().parent.parent
KEY = "k" * 64
NAME = f"image-amd64-{KEY}"
OURS, FORK = 1351, 9999
#: Stand-ins a test writes, which the fixture turns into commits of its checkout: an
#: older commit of `main`, `main`'s tip, a commit of another branch, and one the
#: checkout has never seen.
ON_MAIN, TIP, ELSEWHERE, UNKNOWN = "a" * 40, "f" * 40, "b" * 40, "c" * 40


def _script():
    spec = importlib.util.spec_from_file_location("ci_reuse", REPO / "scripts" / "ci_reuse.py")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules["ci_reuse"] = module
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def _artifact(run: int, *, at: str = "2026-12-26T10:00:00Z", name: str = NAME,
              branch: str = "main", head_repository: int = OURS, expired: bool = False) -> dict:
    return {"id": run * 10, "name": name, "expired": expired, "created_at": at,
            "workflow_run": {"id": run, "repository_id": OURS,
                             "head_repository_id": head_repository, "head_branch": branch,
                             "head_sha": "a" * 40}}


def _run(run: int, *, event: str = "push", branch: str = "main",
         path: str = ".github/workflows/ci.yml", head: str = "owner/valvur",
         sha: str = ON_MAIN) -> dict:
    return {"id": run, "event": event, "head_branch": branch, "path": path,
            "status": "completed", "conclusion": "success", "head_sha": sha,
            "repository": {"full_name": "owner/valvur"},
            "head_repository": {"full_name": head}}


class Api:
    """The two reads the lookup makes, answered from what a test gives it."""

    def __init__(self, artifacts: list[dict], runs: list[dict]):
        self.artifacts, self.runs, self.asked = artifacts, {r["id"]: r for r in runs}, []

    def __call__(self, path: str) -> dict:
        self.asked.append(path)
        if path.startswith("actions/artifacts?"):
            return {"total_count": len(self.artifacts), "artifacts": self.artifacts}
        return self.runs[int(path.removeprefix("actions/runs/"))]


@pytest.fixture
def seed(tmp_path, monkeypatch, capsys):
    """Ask for the amd64 image of `KEY`, from a checkout that has `main` from its
    remote; returns the outputs written and what was printed."""
    root = tmp_path / "checkout"
    root.mkdir()
    _git(root, "init", "-q", "-b", "work")
    _commit(root, {"a.txt": "one\n"}, at=1_000_000)
    commits = {ON_MAIN: _git(root, "rev-parse", "HEAD")}
    _commit(root, {"a.txt": "two\n"}, at=1_000_100)
    commits[TIP] = _git(root, "rev-parse", "HEAD")
    _git(root, "update-ref", "refs/remotes/origin/main", commits[TIP])
    # A commit `main` does not hold, as a tag or another branch would point at.
    _git(root, "checkout", "-q", "-b", "side", commits[ON_MAIN])
    _commit(root, {"b.txt": "side\n"}, at=1_000_200)
    commits[ELSEWHERE] = _git(root, "rev-parse", "HEAD")
    monkeypatch.chdir(root)
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/valvur")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setenv("GITHUB_RUN_ID", "777")

    def ask(api) -> tuple[dict[str, str], str]:
        for run in getattr(api, "runs", {}).values():
            run["head_sha"] = commits.get(run["head_sha"], run["head_sha"])
        output.write_text("")
        assert _script().main(["seed", "amd64", KEY], fetch=api) == 0
        wrote = dict(line.split("=", 1) for line in output.read_text().splitlines())
        return wrote, capsys.readouterr().out

    return ask


def test_an_image_a_run_on_main_built_for_this_key_is_the_one_to_load(seed):
    api = Api([_artifact(41)], [_run(41)])

    wrote, printed = seed(api)

    assert wrote == {"run": "41", "artifact": "410"}
    assert api.asked[0] == f"actions/artifacts?name={NAME}&per_page=100"
    assert "run 41" in printed and KEY in printed


def test_no_image_for_the_key_builds_from_nothing(seed):
    wrote, printed = seed(Api([], []))

    assert wrote == {}
    assert "builds from nothing" in printed


def test_a_pull_requests_image_never_stands_in(seed):
    """The pull request's own branch, and a branch named `main` in a pull request."""
    for artifact, run in ((_artifact(42, branch="feature"), _run(42, event="pull_request",
                                                                branch="feature")),
                          (_artifact(43), _run(43, event="pull_request"))):
        wrote, printed = seed(Api([artifact], [run]))
        assert wrote == {}, run
        assert "builds from nothing" in printed


def test_a_forks_image_never_stands_in(seed):
    """By the artifact's own record, and by the run's when the record does not say."""
    by_record = Api([_artifact(44, head_repository=FORK)], [_run(44, head="someone/valvur")])
    wrote, _ = seed(by_record)
    assert wrote == {}
    assert len(by_record.asked) == 1          # refused before the run is read

    by_run = Api([_artifact(45)], [_run(45, head="someone/valvur")])
    assert seed(by_run)[0] == {}


def test_another_workflows_artifact_of_that_name_never_stands_in(seed):
    wrote, _ = seed(Api([_artifact(46)], [_run(46, path=".github/workflows/other.yml")]))

    assert wrote == {}


def test_the_run_is_read_whatever_the_artifacts_record_says(seed):
    """`main` in the record is a branch's name, and a branch's name proves nothing."""
    api = Api([_artifact(47)], [_run(47, branch="not-main")])

    assert seed(api)[0] == {}
    assert "actions/runs/47" in api.asked


def test_the_runs_commit_must_be_one_of_mains(seed):
    """For a tag's push GitHub names the tag where it names a branch: a tag called
    `main`, on a commit whose workflow is its author's, is `a push to main` by name."""
    for sha in (ON_MAIN, TIP):
        assert seed(Api([_artifact(60)], [_run(60, sha=sha)]))[0] == {
            "run": "60", "artifact": "600"}, sha
    for sha in (ELSEWHERE, UNKNOWN, "", "--help", "main"):
        wrote, printed = seed(Api([_artifact(61)], [_run(61, sha=sha)]))
        assert wrote == {}, sha
        assert "run 61" in printed and "not on main" in printed


def test_a_checkout_that_does_not_have_main_from_its_remote_takes_no_image(seed):
    _git(Path.cwd(), "update-ref", "-d", "refs/remotes/origin/main")

    wrote, printed = seed(Api([_artifact(62)], [_run(62)]))

    assert wrote == {}
    assert "builds from nothing" in printed and "not on main" in printed


def test_an_expired_image_is_not_there(seed):
    assert seed(Api([_artifact(48, expired=True)], [_run(48)]))[0] == {}


def test_an_artifact_of_another_name_is_not_this_keys(seed):
    other = _artifact(49, name=f"image-arm64-{KEY}")

    assert seed(Api([other], [_run(49)]))[0] == {}


def test_the_newest_image_that_may_stand_in_is_taken(seed):
    api = Api([_artifact(50, at="2026-12-20T10:00:00Z"),
               _artifact(52, at="2026-12-25T10:00:00Z"),      # newer, and a pull request's
               _artifact(51, at="2026-12-24T10:00:00Z")],
              [_run(50), _run(51), _run(52, event="pull_request")])

    assert seed(api)[0] == {"run": "51", "artifact": "510"}


def test_this_runs_own_artifact_is_not_one_to_load(seed):
    assert seed(Api([_artifact(777)], [_run(777)]))[0] == {}


def test_a_rerun_builds_from_nothing_and_asks_nobody(seed, monkeypatch):
    """The way to make a run build again: when an image and the tree's build have come
    apart, a re-run of the run on `main` builds a new one."""
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    api = Api([_artifact(41)], [_run(41)])

    wrote, printed = seed(api)

    assert wrote == {} and api.asked == []
    assert "re-run" in printed


@pytest.mark.parametrize("answer", [OSError("no network"), ValueError("not JSON"),
                                    {"message": "Resource not accessible"}, {"artifacts": [7]}])
def test_an_answer_that_cannot_be_read_builds_from_nothing_and_says_so(seed, answer):
    def api(path: str) -> dict:
        if isinstance(answer, Exception):
            raise answer
        return answer

    wrote, printed = seed(api)

    assert wrote == {}
    assert "::warning::" in printed and "builds from nothing" in printed
