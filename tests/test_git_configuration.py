"""The tests run git under a clean configuration (04, Requirement 4.2).

A developer's own configuration may sign every commit, name another default branch or
point at hooks of its own. A test that makes a repository then fails, or passes, on that
machine alone. `conftest.py` gives every test a configuration with nothing in it but
this repository as a safe directory; the files below make commits, branches and tags in
temporary repositories, and are run here under a configuration that does all three.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

#: Files that run `git` in repositories they make: commits, branches, a pushed origin.
SAMPLE = ("tests/test_fileset.py", "tests/test_build_status.py", "tests/test_prepare_release.py",
          "tests/test_mutation_check.py", "tests/test_summary_order.py")


def _hostile(tmp_path: Path) -> Path:
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    for name in ("pre-commit", "commit-msg"):
        hook = hooks / name
        hook.write_text("#!/bin/sh\necho 'a hook of the developer' >&2\nexit 1\n", encoding="utf-8")
        hook.chmod(0o755)
    config = tmp_path / "gitconfig"
    config.write_text(
        "[commit]\n\tgpgsign = true\n[tag]\n\tgpgsign = true\n[gpg]\n\tformat = ssh\n"
        f"[user]\n\tsigningkey = {tmp_path / 'no-such-key'}\n"
        "[init]\n\tdefaultBranch = trunk\n"
        f"[core]\n\thooksPath = {hooks}\n", encoding="utf-8")
    return config


def test_a_hostile_git_configuration_changes_no_result(tmp_path):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": str(_hostile(tmp_path))}
    env.pop("GIT_CONFIG_NOSYSTEM", None)
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-x",
         "-m", "not e2e and not timing", *SAMPLE],
        cwd=REPO, env=env, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout[-3000:]


def test_git_reads_no_configuration_of_the_developers():
    listed = subprocess.run(["git", "config", "--global", "--list"],
                            capture_output=True, text=True, check=False)
    assert listed.stdout.strip() == ""
    assert os.environ["GIT_CONFIG_NOSYSTEM"] == "1"


def test_this_repository_is_still_one_git_will_read():
    """A checkout owned by another user is refused by git unless a configuration names
    it safe, and the clean one would have dropped the name the checkout step gave."""
    named = subprocess.run(["git", "config", "--get-all", "safe.directory"],
                           capture_output=True, text=True, check=False)
    assert str(REPO) in named.stdout.split()
