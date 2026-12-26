#!/usr/bin/env python3
"""What a run of CI need not do again, and what proves it.

    python3 scripts/ci_reuse.py key <arch> <version>    # the image's key, and its time

Standard library alone, so it runs before any install.

**The image's key** is one digest of everything the image's build reads: what the
Dockerfile copies from the tree (the parts `valvur.tree_hash` names, hashed by that
module), the bake file, `.dockerignore`, the version label, the architecture, the time
every file in every layer is stamped with, and how the build is run (`ci.yml`, the
action that reads the version, and this file). Two runs with one key build one image,
which CI's check *two builds of one tree are one image* holds by building it from
nothing in every run.

**The time** is the commit time of the newest commit that changed a file the image
holds. A run's own commit has another time in every run, a pull request's merge commit
most of all, and with it no two runs would share a key. This one is still read from the
commit and is the same wherever the commit is checked out with its history. A checkout
without its history cannot answer, and takes its own commit's time.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import subprocess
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    key = commands.add_parser("key", help="the image's key and the time it is stamped with")
    key.add_argument("arch")
    key.add_argument("version")
    key.set_defaults(run=_key)
    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    raise SystemExit(main())
