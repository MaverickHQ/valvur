#!/usr/bin/env python3
"""What a run of CI need not do again, and what proves it.

    python3 scripts/ci_reuse.py key <arch> <version>    # the image's key, and its time
    python3 scripts/ci_reuse.py seed <arch> <key>       # a run on main that built it
    python3 scripts/ci_reuse.py tested                  # did a pull request's run pass this tree?
    python3 scripts/ci_reuse.py record                  # this run passed this tree: its record

Standard library alone, so it runs before any install. `seed` and `tested` read
GitHub's API with GITHUB_TOKEN, for GITHUB_REPOSITORY.

**The image's key** is one digest of everything the image's build reads: what the
Dockerfile copies from the tree (the parts `valvur.tree_hash` names, hashed by that
module), the bake file, `.dockerignore`, the version label, the architecture, the time
every file in every layer is stamped with, and how the build is run (`ci.yml`, the
action that reads the version, and this file). Two runs with one key build one image,
which CI's check *two builds of one tree are one image* holds by building it from
nothing in every run, on each architecture, and comparing.

**The time** is the commit time of the newest commit that changed a file the image
holds. A run's own commit has another time in every run, a pull request's merge commit
most of all, and with it no two runs would share a key. This one is still read from the
commit and is the same wherever the commit is checked out with its history. A checkout
without its history cannot answer, and takes its own commit's time.

**Where an image may come from.** A run loads an image in place of building it only
when a run of `ci.yml` on a push to `main` of this repository built one for the same
key, and kept it as the artifact `image-<arch>-<key>`. A pull request's run executes
the workflow file the pull request carries, a fork's most of all, so an artifact of
its making proves nothing, whatever it is called; `main` moves by the owner's landing
alone. The run is read, not only the artifact's record of it, since a branch's name
is anybody's. And a run gives its ref's short name alone, which for a tag's push is
the tag's: so the run's commit must be one `main` holds, as this checkout has `main`
from the remote. No such image, an expired one, an answer that cannot be read, or a
re-run of a run: the image is built from nothing, as it always was. A re-run is the
way to ask for that, and the image a re-run keeps is its own build: the job that
keeps an image is the job that built it, in the same attempt.

**A tree already tested.** A phase lands by fast-forward, so the push to `main` is of
a commit whose pull request's run has just passed every check. `tested` lets the run
on `main` skip the work only on proof that it was this tree: a pull request's run
tests GitHub's merge of the branch into `main`, and that tree is the head commit's
only when the branch stood on `main`. The pull request's run names an artifact
`tested-<tree>` after the tree it checked out, once every job it waits on has passed
(`record`). The run on `main` looks for a record of its own tree, made for its own
commit, by a pull request's run of this repository's `ci.yml` that ended in success.
No record, another tree, another commit, a fork's run, a run that failed, an answer
that cannot be read, or a re-run: every check runs, as it always did.

A run is proof for a day, counted from its beginning: the suites that scan read the
day's vulnerability data and the published image, so a tree that passed last week has
not passed today's. And only a run's first attempt is proof. *Re-run failed jobs*
repeats the failed jobs and those that wait on them, the record's among them, and
keeps every other result, so a run of three weeks ago can write a record today. The
API says which attempt a run is on (`run_attempt`, 1 for the first) and when its
newest attempt started (`run_started_at`, which a re-run resets); it does not say
what `created_at` is, so both times must be within the day.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import time
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
#: The workflow whose runs these rules are about.
WORKFLOW = ".github/workflows/ci.yml"
#: What the build reads beside what the Dockerfile copies: its arguments and outputs,
#: and what is left out of its context.
BUILD_FILES = ("docker-bake.hcl", ".dockerignore")
#: How the build is run. A change to any of them is another procedure, and another key.
PROCEDURE = (WORKFLOW, "scripts/ci_reuse.py", ".github/actions/version/action.yml")


def _tree_hash():
    """`valvur.tree_hash`, loaded by its path: the one module that says what the
    Dockerfile copies, and no install is needed to ask it."""
    spec = importlib.util.spec_from_file_location(
        "valvur_tree_hash", REPO / "src" / "valvur" / "tree_hash.py")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def image_inputs(repo: Path) -> dict[str, Path]:
    """Every file or folder of `repo` that ends up in the image or shapes its build."""
    return {**_tree_hash().tree_parts(repo),
            **{name: repo / name for name in BUILD_FILES}}


def _git(repo: Path, *arguments: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *arguments],  # noqa: S603
                          capture_output=True, text=True, check=True).stdout.strip()


def epoch(repo: Path) -> str:
    """The time the image's files are stamped with: the newest commit's that changed
    one of `image_inputs`, or this commit's own where the history is not there."""
    if _git(repo, "rev-parse", "--is-shallow-repository") == "true":
        print("::warning::this checkout has no history: the image takes this commit's "
              "own time, and no other run's image has it")
        return _git(repo, "log", "-1", "--format=%ct")
    paths = sorted(path.relative_to(repo).as_posix() for path in image_inputs(repo).values())
    return _git(repo, "log", "-1", "--format=%ct", "--", *paths)


def image_key(repo: Path, arch: str, version: str) -> str:
    """One digest of everything the build of `repo`'s image reads."""
    tree_hash = _tree_hash()
    lines = ["valvur image key 1", f"arch={arch}", f"version={version}",
             f"epoch={epoch(repo)}",
             f"copied={tree_hash.digest(tree_hash.tree_parts(repo))}"]
    for name in (*BUILD_FILES, *PROCEDURE):
        lines.append(f"{name}={hashlib.sha256((repo / name).read_bytes()).hexdigest()}")
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def fetch(path: str) -> dict:
    """One read of this repository through the REST API."""
    request = urllib.request.Request(
        f"https://api.github.com/repos/{os.environ['GITHUB_REPOSITORY']}/{path}",
        headers={"Accept": "application/vnd.github+json",
                 "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
                 "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.urlopen(request, timeout=30) as reply:  # noqa: S310 — a fixed https URL
        return json.load(reply)


def _not_ours(run: dict, event: str) -> str | None:
    """Why `run` is not a run of this repository's `ci.yml` for `event`, or None when
    it is one."""
    repository = os.environ["GITHUB_REPOSITORY"]
    if run["path"] != WORKFLOW:
        return f"a run of {run['path']}"
    if run["event"] != event:
        return f"a run for a {run['event']}"
    if run["repository"]["full_name"] != repository:
        return "another repository's run"
    if run["head_repository"]["full_name"] != repository:
        return "a fork's run"
    return None


def _kept(name: str, fetch: Callable[[str], dict]) -> list[dict]:
    """The artifacts called `name` that are still there and whose run is this
    repository's own, by their own record, newest first."""
    listed = fetch(f"actions/artifacts?name={name}&per_page=100")["artifacts"]
    kept = [a for a in listed
            if a["name"] == name and not a["expired"] and a.get("workflow_run")
            and a["workflow_run"]["repository_id"] == a["workflow_run"]["head_repository_id"]]
    return sorted(kept, key=lambda a: a["created_at"], reverse=True)


def _on_main(repo: Path, sha: str) -> bool:
    """Whether `sha` is a commit `main` holds, as `repo` has `main` from its remote."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        return False
    return subprocess.run(  # noqa: S603 — an argv list; `sha` is forty hex digits
        ["git", "-C", str(repo), "merge-base", "--is-ancestor", sha,
         "refs/remotes/origin/main"], capture_output=True, check=False).returncode == 0


def seed(repo: Path, arch: str, key: str,
         fetch: Callable[[str], dict]) -> tuple[dict | None, str]:
    """The newest image a run on `main` built for `key`, as its artifact, and a line
    that says which run or why there is none. `repo` is the checkout that knows what
    `main` holds."""
    if os.environ.get("GITHUB_RUN_ATTEMPT", "1") != "1":
        return None, "this is a re-run"
    refused = "no run on main has built an image for this key"
    for artifact in _kept(f"image-{arch}-{key}", fetch):
        record = artifact["workflow_run"]
        if record["head_branch"] != "main" or str(record["id"]) == os.environ.get("GITHUB_RUN_ID"):
            continue
        run = fetch(f"actions/runs/{record['id']}")
        why = _not_ours(run, "push") or (
            None if run["head_branch"] == "main" else f"a push to {run['head_branch']}")
        if why is None and not _on_main(repo, run["head_sha"]):
            why = "a push of a commit that is not on main, as this checkout has it"
        if why is None:
            return artifact, f"run {run['id']} on main built it"
        refused = f"run {run['id']} holds one and is {why}"
    return None, refused


#: How long a run is proof, in seconds: the data the suites read is a day's.
FRESH = 24 * 60 * 60


def _age(run: dict, now: float) -> float:
    """Seconds since `run` began, by GitHub's clock and this machine's: since it was
    created or its newest attempt started, whichever is longer ago."""
    began = min(datetime.strptime(run[field], "%Y-%m-%dT%H:%M:%SZ")
                for field in ("created_at", "run_started_at"))
    return now - began.replace(tzinfo=UTC).timestamp()


def tested(repo: Path, fetch: Callable[[str], dict], *,
           now: float | None = None) -> tuple[dict | None, str]:
    """The pull request's run that passed every check on `repo`'s tree, for this
    commit, in one attempt begun within the last day, and a line that says which or
    why there is none."""
    if (os.environ.get("GITHUB_EVENT_NAME") != "push"
            or os.environ.get("GITHUB_REF") != "refs/heads/main"):
        return None, "this is not a push to main"
    if os.environ.get("GITHUB_RUN_ATTEMPT", "1") != "1":
        return None, "this is a re-run"
    sha, tree = os.environ["GITHUB_SHA"], _git(repo, "rev-parse", "HEAD^{tree}")
    refused = f"no pull request's run recorded tree {tree} for this commit"
    for artifact in _kept(f"tested-{tree}", fetch):
        record = artifact["workflow_run"]
        if record["head_sha"] != sha:
            continue
        run = fetch(f"actions/runs/{record['id']}")
        why = _not_ours(run, "pull_request")
        if why is None and run["head_sha"] != sha:
            why = "a run for another commit"
        if why is None and (run["status"] != "completed" or run["conclusion"] != "success"):
            why = f"a run that ended {run['conclusion'] or run['status']}"
        if why is None and run["run_attempt"] != 1:
            why = "a run that was run again, which keeps results from before"
        if why is None and _age(run, time.time() if now is None else now) > FRESH:
            why = "a run that began more than a day ago"
        if why is None:
            return artifact, f"run {run['id']} passed every check on tree {tree}"
        refused = f"run {run['id']} recorded this tree and is {why}"
    return None, refused


def passed(needs: str) -> list[str]:
    """The jobs of `needs`, GitHub's `needs` context as JSON, that did not succeed;
    `["no job"]` when it names none."""
    try:
        jobs = json.loads(needs)
    except ValueError:
        jobs = None
    if not isinstance(jobs, dict) or not jobs:
        return ["no job"]
    return sorted(name for name, job in jobs.items() if job.get("result") != "success")


def _output(**values: str) -> None:
    if path := os.environ.get("GITHUB_OUTPUT"):
        with open(path, "a", encoding="utf-8") as out:
            out.writelines(f"{key}={value}\n" for key, value in values.items())


def _key(args: argparse.Namespace) -> int:
    repo = Path.cwd()
    key, time = image_key(repo, args.arch, args.version), epoch(repo)
    print(f"image key for {args.arch}, version {args.version}: {key}")
    print(f"image time: {time} (the newest commit that changed what the image holds)")
    _output(key=key, epoch=time)
    return 0


def _seed(args: argparse.Namespace, fetch: Callable[[str], dict]) -> int:
    what = f"the {args.arch} image for key {args.key}"
    try:
        artifact, why = seed(Path.cwd(), args.arch, args.key, fetch)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"::warning::the runs on main could not be read: {error!r}")
        artifact, why = None, "the runs on main could not be read"
    if artifact is None:
        print(f"image: {what} builds from nothing: {why}")
        return 0
    print(f"image: {what} is reused: {why}")
    _output(run=str(artifact["workflow_run"]["id"]), artifact=str(artifact["id"]))
    return 0


def _tested(fetch: Callable[[str], dict]) -> int:
    try:
        artifact, why = tested(Path.cwd(), fetch)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"::warning::the pull request's runs could not be read: {error!r}")
        artifact, why = None, "the pull request's runs could not be read"
    if artifact is None:
        print(f"tested: this run runs every check: {why}")
        return 0
    print(f"::notice::this tree is not tested again: {why}")
    _output(tested="true", run=str(artifact["workflow_run"]["id"]))
    return 0


def _record() -> int:
    failed = passed(os.environ.get("NEEDS", ""))
    if failed:
        print(f"::error::no record of this tree: {', '.join(failed)} did not pass")
        return 1
    tree = _git(Path.cwd(), "rev-parse", "HEAD^{tree}")
    print(f"every job passed on tree {tree}")
    _output(tree=tree)
    return 0


def main(argv: list[str] | None = None, *, fetch: Callable[[str], dict] = fetch) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    key = commands.add_parser("key", help="the image's key and the time it is stamped with")
    key.add_argument("arch")
    key.add_argument("version")
    key.set_defaults(run=_key)
    found = commands.add_parser("seed", help="a run on main that built the image for a key")
    found.add_argument("arch")
    found.add_argument("key")
    found.set_defaults(run=lambda args: _seed(args, fetch))
    commands.add_parser("tested", help="whether a pull request's run passed this tree"
                        ).set_defaults(run=lambda args: _tested(fetch))
    commands.add_parser("record", help="this run's record of the tree it passed"
                        ).set_defaults(run=lambda args: _record())
    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    raise SystemExit(main())
