"""`scripts/lane.sh`: one command for each lane (04, Requirement 7; D83n).

The seam is the script, run in a temporary repository whose `origin` is a bare
repository beside it. The remote runner is the boundary, and is faked two ways: one
that only records the script it was handed, and one that also runs it here, so the
whole journey (base commit, patch, fresh folder, the gate, the folder gone) is
exercised with no machine involved.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

LANE = Path(__file__).resolve().parents[1] / "scripts" / "lane.sh"

#: What stands in for `scripts/verify.sh` in the temporary repository: it says where
#: it ran and what it found there, and ends as the tree tells it to.
STUB_GATE = """#!/bin/sh
echo "ran in $(pwd)"
for name in committed.txt tracked.txt untracked.txt ignored.txt big.bin; do
  if [ -f "$name" ]; then echo "has $name $(git hash-object "$name")"
  else echo "lacks $name"; fi
done
echo "staged: $(git diff --cached --name-only | sort | tr '\\n' ' ')"
echo "THE GATE'S OWN LAST LINE"
[ -f fail.flag ] && exit 3
exit 0
"""


def _blob(path: Path) -> str:
    """What `git hash-object` prints for a file: the one digest every machine with git
    can make, where the name of the SHA-256 program differs between them."""
    data = path.read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def _git(cwd: Path, *args: str) -> str:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
        cwd=cwd, env=env, capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """A clone that stands one commit on `origin/main`, with an unpushed commit, an
    uncommitted change, an untracked file and an ignored one."""
    origin = tmp_path / "origin.git"
    _git(tmp_path, "init", "-q", "--bare", str(origin))
    clone = tmp_path / "clone"
    _git(tmp_path, "clone", "-q", str(origin), str(clone))
    (clone / "scripts").mkdir()
    shutil.copy(LANE, clone / "scripts" / "lane.sh")
    gate = clone / "scripts" / "verify.sh"
    gate.write_text(STUB_GATE, encoding="utf-8")
    gate.chmod(0o755)
    (clone / ".gitignore").write_text("ignored.txt\n", encoding="utf-8")
    (clone / "tracked.txt").write_text("as pushed\n", encoding="utf-8")
    _git(clone, "add", "-A")
    _git(clone, "commit", "-q", "-m", "base")
    _git(clone, "push", "-q", "origin", "HEAD:main")
    _git(clone, "fetch", "-q", "origin")
    (clone / "committed.txt").write_text("committed, not pushed\n", encoding="utf-8")
    _git(clone, "add", "committed.txt")
    _git(clone, "commit", "-q", "-m", "unpushed")
    (clone / "tracked.txt").write_text("changed, not committed\n", encoding="utf-8")
    (clone / "untracked.txt").write_text("never added\n", encoding="utf-8")
    (clone / "ignored.txt").write_text("git ignores this\n", encoding="utf-8")
    return clone


def _runner(tmp_path: Path, *, runs: bool, trailing: str = "") -> tuple[Path, Path]:
    """A remote runner: it keeps each script it is handed, numbered, and with `runs`
    it runs the script here as a remote machine would. `trailing` is what the runner
    itself prints after the script has ended."""
    kept = tmp_path / "handed"
    kept.mkdir()
    runner = tmp_path / "runner.sh"
    runner.write_text(
        "#!/bin/sh\n"
        f'n=$(ls "{kept}" | wc -l | tr -d " ")\n'
        f'printf %s "$1" > "{kept}/$n.sh"\n'
        + (f'sh -c "$1"\nended=$?\nprintf "{trailing}"\nexit $ended\n' if runs
           else "exit 0\n"), encoding="utf-8")
    runner.chmod(0o755)
    return runner, kept


def _lane(tree: Path, *args: str, runner: Path | None = None, **env: str):
    environ = {k: v for k, v in os.environ.items() if not k.startswith("VALVUR_LANE")}
    environ |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", **env}
    if runner is not None:
        environ["VALVUR_LANE_REMOTE"] = str(runner)
    if "TMPDIR" in env:
        # Linux's `mktemp` refuses a folder that is not there; macOS's goes elsewhere.
        Path(env["TMPDIR"]).mkdir(exist_ok=True)
    return subprocess.run([str(tree / "scripts" / "lane.sh"), *args], cwd=tree, env=environ,
                          capture_output=True, text=True, check=False)


def _handed(kept: Path) -> list[str]:
    scripts = sorted(kept.iterdir(), key=lambda p: int(p.stem))
    return [p.read_text(encoding="utf-8") for p in scripts]


def test_with_no_runner_set_the_lane_runs_here_and_says_so(tree):
    done = _lane(tree, "gate")
    lines = done.stdout.splitlines()
    assert "no remote runner" in lines[0] and "running here" in lines[0]
    assert f"ran in {tree.resolve()}" in done.stdout
    assert lines[-1] == "THE GATE'S OWN LAST LINE"
    assert done.returncode == 0


def test_gate_sends_the_base_commit_and_one_patch_and_pushes_nothing(tree, tmp_path):
    runner, kept = _runner(tmp_path, runs=True)
    origin = tmp_path / "origin.git"
    before = _git(origin, "for-each-ref")
    base = _git(tree, "merge-base", "HEAD", "origin/main")
    done = _lane(tree, "gate", runner=runner, TMPDIR=str(tmp_path / "there"))
    assert done.returncode == 0, done.stdout + done.stderr
    (script,) = _handed(kept)
    assert base in script
    assert "push" not in script
    assert _git(origin, "for-each-ref") == before
    said = done.stdout
    for name in ("committed.txt", "tracked.txt", "untracked.txt"):
        assert f"has {name} {_blob(tree / name)}" in said
    assert "lacks ignored.txt" in said


def test_the_patch_is_applied_to_the_index_in_a_fresh_folder(tree, tmp_path):
    runner, kept = _runner(tmp_path, runs=True)
    there = tmp_path / "there"
    there.mkdir()
    done = _lane(tree, "gate", runner=runner, TMPDIR=str(there))
    (script,) = _handed(kept)
    assert "git apply --index" in script
    ran_in = re.search(r"^ran in (.+)$", done.stdout, re.M).group(1)
    assert Path(ran_in).resolve() != tree.resolve()
    assert str(there.resolve()) in str(Path(ran_in).resolve())
    assert "staged: committed.txt tracked.txt untracked.txt" in done.stdout
    assert list(there.iterdir()) == []          # the folder is removed when the lane ends


def test_a_large_patch_travels_in_pieces_and_is_joined(tree, tmp_path):
    (tree / "big.bin").write_bytes(os.urandom(12_000))     # does not compress
    runner, kept = _runner(tmp_path, runs=True)
    there = tmp_path / "there"
    there.mkdir()
    done = _lane(tree, "gate", runner=runner, TMPDIR=str(there), VALVUR_LANE_PIECE_BYTES="3000")
    assert done.returncode == 0, done.stdout + done.stderr
    assert len(_handed(kept)) > 3
    assert f"has big.bin {_blob(tree / 'big.bin')}" in done.stdout
    assert list(there.iterdir()) == []


def test_gate_runs_verify_sh_itself(tree, tmp_path):
    runner, kept = _runner(tmp_path, runs=False)
    _lane(tree, "gate", runner=runner, VALVUR_LANE_REPOSITORY="https://example.invalid/project.git")
    # The script's own lines, without the patch it carries.
    lines = [line for line in _handed(kept)[-1].splitlines() if len(line) < 400]
    assert any(line.startswith("( scripts/verify.sh )") for line in lines)
    for step in ("ruff", "mypy", "pytest", "check_layers", "check_traceability", "uv run"):
        assert not any(step in line for line in lines), step


def test_run_runs_the_given_command_on_that_tree(tree, tmp_path):
    runner, _ = _runner(tmp_path, runs=True)
    done = _lane(tree, "run", "cat untracked.txt && echo ran-the-command", runner=runner,
                 TMPDIR=str(tmp_path / "there"))
    assert "never added" in done.stdout
    assert "ran-the-command" in done.stdout
    assert done.returncode == 0


def test_a_failed_gate_ends_non_zero_and_its_last_lines_are_still_printed(tree, tmp_path):
    (tree / "fail.flag").write_text("", encoding="utf-8")
    runner, _ = _runner(tmp_path, runs=True)
    done = _lane(tree, "gate", runner=runner, TMPDIR=str(tmp_path / "there"))
    assert done.returncode == 3
    assert "THE GATE'S OWN LAST LINE" in done.stdout


def test_the_gates_own_last_line_is_the_lanes_last_line(tree, tmp_path):
    # A runner may close what it carries back with empty lines of its own.
    runner, _ = _runner(tmp_path, runs=True, trailing="\\n\\n")
    done = _lane(tree, "gate", runner=runner, TMPDIR=str(tmp_path / "there"))
    assert done.stdout.endswith("THE GATE'S OWN LAST LINE\n")
    assert done.returncode == 0


def test_an_origin_given_as_git_at_host_is_fetched_over_https(tree, tmp_path):
    _git(tree, "remote", "set-url", "origin", "git@example.invalid:someone/project.git")
    runner, kept = _runner(tmp_path, runs=False)
    _lane(tree, "gate", runner=runner)
    script = _handed(kept)[-1]
    assert "https://example.invalid/someone/project.git" in script
    assert "git@" not in script


def test_an_unknown_lane_is_refused_with_the_lanes_there_are(tree):
    done = _lane(tree, "deploy")
    assert done.returncode == 2
    assert "gate" in done.stderr and "run" in done.stderr


def test_the_script_names_no_machine_account_or_private_path():
    text = LANE.read_text(encoding="utf-8")
    # A home folder's prefix on a Mac, written in two pieces: a search of this
    # repository for that prefix then finds no line, this one included.
    home = "/Users" + "/"
    for pattern in (home, r"/home/[a-z]", r"\b\d{1,3}(?:\.\d{1,3}){3}\b",
                    r"\bi-[0-9a-f]{8,}\b", r"arn:", r"amazonaws", r"\bssh\s",
                    r"[a-z0-9._-]+@[a-z0-9-]+\.[a-z]{2,}", r"github\.com"):
        assert not re.search(pattern, text, re.I), pattern
